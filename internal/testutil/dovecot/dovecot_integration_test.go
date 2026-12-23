// SPDX-License-Identifier: MIT

//go:build integration

package dovecot_test

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/dovecot"
)

// LMTPS completes a TLS 1.3 ML-KEM handshake and refuses classical key exchange and TLS 1.2, so the contract
// tests can't pass over a classical connection (invariant 6). That holds wherever the settings are, but at the
// top level they lock classical IMAP clients out too, and in protocol lmtp they don't (docs/usage.md, "Dovecot
// example").
func TestPQOnly(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		profile        dovecot.Profile
		imapsClassical bool
	}{
		{dovecot.Default, false},
		{dovecot.LMTPTLS, true},
	} {
		t.Run(string(tc.profile), func(t *testing.T) {
			t.Parallel()
			s := dovecot.Start(t, tc.profile)
			checkListener(t, s, "lmtps", s.Addr, false)
			checkListener(t, s, "imaps", s.IMAPSAddr, tc.imapsClassical)
		})
	}
}

// checkListener checks that the listener at addr accepts a PQ handshake, and classical ones only if classical.
func checkListener(t *testing.T, s *dovecot.Server, name, addr string, classical bool) {
	t.Helper()
	c, err := dial(t, s, addr, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: dovecot.Groups})
	if err != nil {
		t.Fatalf("%s: PQ handshake: %v", name, err)
	}
	if got := c.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Errorf("%s: negotiated %v, want %v", name, got, tls.X25519MLKEM768)
	}
	_ = c.Close()

	for client, cfg := range map[string]*tls.Config{
		"classical": {MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		"tls12":     {MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
	} {
		c, err := dial(t, s, addr, cfg)
		if err == nil {
			_ = c.Close()
		}
		if (err == nil) != classical {
			t.Errorf("%s: %s handshake: %v, want accepted = %t", name, client, err, classical)
		}
	}
}

func dial(t *testing.T, s *dovecot.Server, addr string, cfg *tls.Config) (*tls.Conn, error) {
	t.Helper()
	cfg.RootCAs, cfg.ServerName = s.RootCAs, dovecot.ServerName
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	tc, ok := c.(*tls.Conn)
	if !ok {
		t.Fatalf("dial returned %T", c)
	}
	return tc, nil
}
