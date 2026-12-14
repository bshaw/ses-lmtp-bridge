// SPDX-License-Identifier: MIT

package pqtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

func TestCheckGroups(t *testing.T) {
	t.Parallel()
	tests := []struct {
		groups []tls.CurveID
		want   error
	}{
		{nil, nil},
		{AllowedGroups(), nil},
		{DefaultGroups(), nil},
		{[]tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}, nil},
		{[]tls.CurveID{tls.X25519}, ErrGroup},
		{[]tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}, ErrGroup},
		{[]tls.CurveID{tls.X25519MLKEM768, tls.X25519MLKEM768}, ErrGroupRepeat},
	}
	for _, tc := range tests {
		if err := CheckGroups(tc.groups); !errors.Is(err, tc.want) {
			t.Errorf("CheckGroups(%v) = %v, want %v", tc.groups, err, tc.want)
		}
	}
	if !slices.Equal(DefaultGroups(), []tls.CurveID{tls.X25519MLKEM768}) {
		t.Errorf("DefaultGroups() = %v", DefaultGroups())
	}
	// Callers get copies: changing one can't widen the policy.
	a, d := AllowedGroups(), DefaultGroups()
	a[0], d[0] = tls.X25519, tls.X25519
	if CheckGroups([]tls.CurveID{tls.X25519}) == nil || DefaultGroups()[0] != tls.X25519MLKEM768 {
		t.Error("a caller's copy changed the policy")
	}
}

func TestConfig(t *testing.T) {
	t.Parallel()
	groups := []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519MLKEM768}
	c := Config(groups)
	if c.MinVersion != tls.VersionTLS13 || c.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions %x..%x, want TLS 1.3 only", c.MinVersion, c.MaxVersion)
	}
	if !slices.Equal(c.CurvePreferences, groups) {
		t.Errorf("CurvePreferences = %v, want %v", c.CurvePreferences, groups)
	}
	if c.InsecureSkipVerify || c.ClientSessionCache != nil || c.VerifyConnection != nil {
		t.Errorf("verification or session settings changed: %+v", c)
	}
	groups[0] = tls.X25519
	if c.CurvePreferences[0] != tls.SecP256r1MLKEM768 {
		t.Error("Config shares the caller's slice")
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	groups := []tls.CurveID{tls.X25519MLKEM768}
	tests := []struct {
		cs   tls.ConnectionState
		want error
	}{
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, nil},
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}, ErrNegotiated},
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.SecP256r1MLKEM768}, ErrNegotiated},
		{tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.X25519MLKEM768}, ErrNegotiated},
		{tls.ConnectionState{}, ErrNegotiated},
	}
	for _, tc := range tests {
		if err := Check(tc.cs, groups); !errors.Is(err, tc.want) {
			t.Errorf("Check(%x, %v) = %v, want %v", tc.cs.Version, tc.cs.CurveID, err, tc.want)
		}
	}
}

func TestIsPolicyError(t *testing.T) {
	t.Parallel()
	errOther := errors.New("other")
	for err, want := range map[error]bool{
		nil:                                      false,
		errOther:                                 false,
		ErrNegotiated:                            true,
		fmt.Errorf("wrapped: %w", ErrNegotiated): true,
		tls.AlertError(40):                       true,
		tls.AlertError(70):                       true,
		tls.AlertError(71):                       true,
		tls.AlertError(80):                       false,
		&net.OpError{Op: "remote error", Err: tls.AlertError(71)}:                                     true,
		&net.OpError{Op: "remote error", Err: tls.AlertError(80)}:                                     false,
		&net.OpError{Op: "read", Err: tls.AlertError(40)}:                                             true,
		&net.OpError{Op: "read", Err: errOther}:                                                       false,
		&net.OpError{Op: "remote error"}:                                                              false,
		&net.OpError{Op: "remote error", Err: remoteAlert(70)}:                                        true,
		&net.OpError{Op: "remote error", Err: remoteAlert(80)}:                                        false,
		&net.OpError{Op: "read", Err: remoteAlert(40)}:                                                false,
		&net.OpError{Op: "proxyconnect", Err: &net.OpError{Op: "remote error", Err: remoteAlert(40)}}: true,
		&net.OpError{Op: "proxyconnect", Err: &net.OpError{Op: "remote error", Err: remoteAlert(80)}}: false,
		&net.OpError{Op: "proxyconnect", Err: errOther}:                                               false,
		tls.RecordHeaderError{Msg: "not TLS"}:                                                         true,
		fmt.Errorf("dial: %w", tls.RecordHeaderError{}):                                               true,
	} {
		if got := IsPolicyError(err); got != want {
			t.Errorf("IsPolicyError(%v) = %v, want %v", err, got, want)
		}
	}
}

// remoteAlert stands in for crypto/tls's unexported type for a received alert: same message, other type.
type remoteAlert uint8

func (a remoteAlert) Error() string { return tls.AlertError(a).Error() }

// TestPeerAlerts runs real handshakes against servers that a PQ-only client can't agree with, so a change in
// how crypto/tls reports a received alert fails here (it's what IsPolicyError's last branch relies on).
func TestPeerAlerts(t *testing.T) {
	t.Parallel()
	for name, server := range map[string]*tls.Config{
		"classical": {CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		"tls12":     {MaxVersion: tls.VersionTLS12},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := handshake(t, server)
			if !IsPolicyError(err) {
				t.Fatalf("handshake error %v (%T) is not a policy error", err, errors.Unwrap(err))
			}
			if _, ok := errors.AsType[tls.AlertError](err); ok {
				t.Errorf("received alert %v is an AlertError; the remote-error branch is no longer exercised", err)
			}
		})
	}
}

// handshake runs one client handshake with Config(DefaultGroups()) against server over TCP (net.Pipe can
// deadlock when a side sends an alert) and returns the client's error.
func handshake(t *testing.T, server *tls.Config) error {
	t.Helper()
	cert, roots := selfSigned(t)
	server.Certificates = []tls.Certificate{cert}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if tc, ok := c.(*tls.Conn); ok {
			_ = tc.HandshakeContext(t.Context())
		}
		_ = c.Close()
	}()
	c := Config(DefaultGroups())
	c.RootCAs = roots
	c.ServerName = "pqtls.example.com"
	conn, err := (&tls.Dialer{Config: c}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err == nil {
		_ = conn.Close()
		t.Fatal("handshake succeeded")
	}
	return err
}

// selfSigned returns a certificate for pqtls.example.com and a pool that trusts it.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              []string{"pqtls.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, roots
}
