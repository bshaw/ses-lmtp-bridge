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

// Dovecot completes a TLS 1.3 ML-KEM handshake and refuses classical key exchange and TLS 1.2, so the
// contract tests can't pass over a classical connection (invariant 6).
func TestPQOnly(t *testing.T) {
	t.Parallel()
	s := dovecot.Start(t, dovecot.Default)
	dial := func(cfg *tls.Config) (*tls.Conn, error) {
		cfg.RootCAs, cfg.ServerName = s.RootCAs, dovecot.ServerName
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
		c, err := d.DialContext(t.Context(), "tcp", s.Addr)
		if err != nil {
			return nil, err
		}
		tc, ok := c.(*tls.Conn)
		if !ok {
			t.Fatalf("dial returned %T", c)
		}
		return tc, nil
	}

	c, err := dial(&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: dovecot.Groups})
	if err != nil {
		t.Fatalf("PQ handshake: %v", err)
	}
	if got := c.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Errorf("negotiated %v, want %v", got, tls.X25519MLKEM768)
	}
	_ = c.Close()

	for name, cfg := range map[string]*tls.Config{
		"classical": {MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		"tls12":     {MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
	} {
		if c, err := dial(cfg); err == nil {
			_ = c.Close()
			t.Errorf("%s handshake succeeded", name)
		}
	}
}
