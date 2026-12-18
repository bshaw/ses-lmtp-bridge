// SPDX-License-Identifier: MIT

//go:build integration

package emulator_test

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/emulator"
)

// The proxy completes a TLS 1.3 ML-KEM handshake and refuses classical key exchange and TLS 1.2, so a
// client path that skipped the PQ-only transport fails (invariant 6).
func TestProxyIsPQOnly(t *testing.T) {
	t.Parallel()
	e := emulator.Start(t)
	addr := e.URL[len("https://"):]
	dial := func(cfg *tls.Config) (*tls.Conn, error) {
		cfg.RootCAs = e.RootCAs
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

	c, err := dial(&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: emulator.Groups})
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
