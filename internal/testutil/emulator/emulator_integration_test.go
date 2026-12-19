// SPDX-License-Identifier: MIT

//go:build integration

package emulator_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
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

// result is what a request through the proxy got.
type result struct {
	status int
	header http.Header
	body   []byte
	err    error
}

// getter returns a function that GETs the emulator's health endpoint through the proxy.
func getter(t *testing.T, e *emulator.Emulator) func(timeout time.Duration) result {
	t.Helper()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: e.RootCAs, MinVersion: tls.VersionTLS13, CurvePreferences: emulator.Groups,
	}}}
	t.Cleanup(hc.CloseIdleConnections)
	return func(timeout time.Duration) result {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.URL+"/__admin/health", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return result{err: err}
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return result{status: resp.StatusCode, header: resp.Header, body: b, err: err}
	}
}

// always is a rule that gives every request f and counts them.
func always(e *emulator.Emulator, f emulator.Fault) *atomic.Int32 {
	var n atomic.Int32
	e.SetFaults(func(*http.Request) emulator.Fault { n.Add(1); return f })
	return &n
}

// Respond, Drop and DropAfter each do what they say, and SetFaults(nil) forwards again.
func TestProxyActions(t *testing.T) {
	t.Parallel()
	e := emulator.Start(t)
	get := getter(t, e)

	ok := get(10 * time.Second)
	if ok.err != nil || ok.status != http.StatusOK || len(ok.body) == 0 {
		t.Fatalf("forward: status %d, %d body bytes, %v", ok.status, len(ok.body), ok.err)
	}

	always(e, emulator.SQSError(http.StatusBadRequest, "ThrottlingException"))
	r := get(10 * time.Second)
	if r.err != nil || r.status != http.StatusBadRequest ||
		r.header.Get("X-Amzn-Query-Error") != "ThrottlingException;Sender" ||
		!strings.Contains(string(r.body), `"com.amazonaws.sqs#ThrottlingException"`) {
		t.Errorf("respond: status %d, body %q, %v", r.status, r.body, r.err)
	}

	// The emulator acting on a DropAfter request is checked through SQS in awsclient's fault tests.
	for name, a := range map[string]emulator.Action{"drop": emulator.Drop, "drop after": emulator.DropAfter} {
		n := always(e, emulator.Fault{Action: a})
		if r := get(10 * time.Second); r.err == nil || n.Load() == 0 {
			t.Errorf("%s: status %d with %d of %d body bytes, no error, %d requests seen",
				name, r.status, len(r.body), len(ok.body), n.Load())
		}
	}

	e.SetFaults(nil)
	if r := get(10 * time.Second); r.err != nil || r.status != http.StatusOK {
		t.Errorf("after SetFaults(nil): status %d, %v", r.status, r.err)
	}
}

// DateOffset shifts the Date header, and Delay holds a request until it passes or the client gives up.
func TestProxyDateAndDelay(t *testing.T) {
	t.Parallel()
	e := emulator.Start(t)
	get := getter(t, e)

	always(e, emulator.Fault{DateOffset: time.Hour})
	r := get(10 * time.Second)
	if d, err := http.ParseTime(r.header.Get("Date")); r.err != nil || err != nil || time.Until(d) < 59*time.Minute {
		t.Errorf("date offset: Date %q, %v; want about an hour ahead", r.header.Get("Date"), r.err)
	}

	always(e, emulator.Fault{Delay: 300 * time.Millisecond})
	start := time.Now()
	if r := get(10 * time.Second); r.err != nil || time.Since(start) < 300*time.Millisecond {
		t.Errorf("delay: %v after %v, want success after at least 300ms", r.err, time.Since(start))
	}

	always(e, emulator.Fault{Delay: time.Minute})
	start = time.Now()
	if r := get(200 * time.Millisecond); r.err == nil || time.Since(start) > 30*time.Second {
		t.Errorf("delay past the client's deadline: %v after %v", r.err, time.Since(start))
	}
}

// Truncate sends the status, the headers and half the body before the connection ends.
func TestProxyTruncate(t *testing.T) {
	t.Parallel()
	e := emulator.Start(t)
	get := getter(t, e)
	ok := get(10 * time.Second)
	if ok.err != nil || ok.header.Get("Content-Length") == "" {
		t.Fatalf("forward: %v, Content-Length %q; Truncate needs a length to halve", ok.err, ok.header.Get("Content-Length"))
	}
	always(e, emulator.Fault{Action: emulator.Truncate})
	if r := get(10 * time.Second); r.err == nil || r.status != http.StatusOK || len(r.body) != len(ok.body)/2 {
		t.Errorf("truncate: status %d with %d of %d body bytes, %v; want 200, half, an error",
			r.status, len(r.body), len(ok.body), r.err)
	}
}

// Stall sends half the body, holds the rest for Pause, then sends it; a client that gives up during the pause
// gets only the first half.
func TestProxyStall(t *testing.T) {
	t.Parallel()
	e := emulator.Start(t)
	get := getter(t, e)
	ok := get(10 * time.Second)
	if ok.err != nil || ok.header.Get("Content-Length") == "" {
		t.Fatalf("forward: %v, Content-Length %q; Stall needs a length to halve", ok.err, ok.header.Get("Content-Length"))
	}
	var stalls atomic.Int32
	always(e, emulator.Fault{Action: emulator.Stall, Pause: 300 * time.Millisecond, OnStall: func() { stalls.Add(1) }})
	start := time.Now()
	if r := get(10 * time.Second); r.err != nil || !bytes.Equal(r.body, ok.body) || time.Since(start) < 300*time.Millisecond {
		t.Errorf("stall: %d of %d body bytes, %v after %v; want the whole body after at least 300ms",
			len(r.body), len(ok.body), r.err, time.Since(start))
	}
	if n := stalls.Load(); n != 1 {
		t.Errorf("OnStall called %d times, want once", n)
	}
	always(e, emulator.Fault{Action: emulator.Stall, Pause: time.Minute})
	start = time.Now()
	if r := get(time.Second); r.err == nil || r.status != http.StatusOK || len(r.body) != len(ok.body)/2 ||
		time.Since(start) > 30*time.Second {
		t.Errorf("stall past the client's deadline: status %d with %d of %d body bytes, %v after %v; "+
			"want 200, half, an error", r.status, len(r.body), len(ok.body), r.err, time.Since(start))
	}
}
