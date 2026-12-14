// SPDX-License-Identifier: MIT

package obs_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
)

func do(t *testing.T, h http.Handler, method, path string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), method, path, body))
	return w
}

func TestHandlerMetrics(t *testing.T) {
	t.Parallel()
	r := obs.NewRegistry()
	r.Counter("seslmtp_x_total", "X.").Inc()
	w := do(t, obs.Handler(r, obs.Health{}), http.MethodGet, "/metrics", nil)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != obs.ContentType {
		t.Fatalf("%d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if !strings.Contains(w.Body.String(), "seslmtp_x_total 1\n") {
		t.Errorf("body:\n%s", w.Body)
	}
}

func TestHealthz(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	const window = 10 * time.Minute
	for _, tc := range []struct {
		name  string
		alive func() time.Time
		want  int
	}{
		{"fresh", func() time.Time { return now }, http.StatusOK},
		{"at the window", func() time.Time { return now.Add(-window) }, http.StatusOK},
		{"past the window", func() time.Time { return now.Add(-window - time.Nanosecond) }, http.StatusServiceUnavailable},
		{"ahead, within the window", func() time.Time { return now.Add(window) }, http.StatusOK},
		{"ahead past the window", func() time.Time { return now.Add(window + time.Nanosecond) }, http.StatusServiceUnavailable},
		{"no source", nil, http.StatusServiceUnavailable},
	} {
		h := obs.Handler(obs.NewRegistry(), obs.Health{Alive: tc.alive, Window: window, Now: func() time.Time { return now }})
		w := do(t, h, http.MethodGet, "/healthz", nil)
		if w.Code != tc.want || w.Body.String() != statusBody(tc.want) {
			t.Errorf("%s: %d %q, want %d", tc.name, w.Code, w.Body, tc.want)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: no Cache-Control", tc.name)
		}
	}
}

// statusBody is the whole body /healthz and /readyz may send for code: no detail (design §7).
func statusBody(code int) string {
	if code == http.StatusOK {
		return "ok\n"
	}
	return "unavailable\n"
}

func TestHealthzRealClock(t *testing.T) {
	t.Parallel()
	h := obs.Handler(obs.NewRegistry(), obs.Health{Alive: time.Now, Window: time.Minute})
	if w := do(t, h, http.MethodGet, "/healthz", nil); w.Code != http.StatusOK {
		t.Errorf("%d", w.Code)
	}
}

func TestReadyz(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ready func() bool
		want  int
	}{
		{nil, http.StatusOK},
		{func() bool { return true }, http.StatusOK},
		{func() bool { return false }, http.StatusServiceUnavailable},
	} {
		w := do(t, obs.Handler(obs.NewRegistry(), obs.Health{Ready: tc.ready}), http.MethodGet, "/readyz", nil)
		if w.Code != tc.want || w.Body.String() != statusBody(tc.want) || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%d %q %q, want %d", w.Code, w.Body, w.Header().Get("Cache-Control"), tc.want)
		}
	}
}

func TestHandlerRefuses(t *testing.T) {
	t.Parallel()
	h := obs.Handler(obs.NewRegistry(), obs.Health{Alive: time.Now, Window: time.Minute})
	for _, tc := range []struct {
		method, path string
		body         io.Reader
		want         int
	}{
		{http.MethodPost, "/metrics", nil, http.StatusMethodNotAllowed},
		{http.MethodPut, "/healthz", nil, http.StatusMethodNotAllowed},
		{http.MethodDelete, "/readyz", nil, http.StatusMethodNotAllowed},
		{http.MethodOptions, "/metrics", nil, http.StatusMethodNotAllowed},
		{http.MethodHead, "/metrics", nil, http.StatusOK},
		{http.MethodHead, "/readyz", nil, http.StatusOK},
		{http.MethodGet, "/", nil, http.StatusNotFound},
		{http.MethodGet, "/metrics/", nil, http.StatusNotFound},
		{http.MethodGet, "/debug/pprof/heap", nil, http.StatusNotFound},
		{http.MethodGet, "/healthz", strings.NewReader("x"), http.StatusRequestEntityTooLarge},
		{http.MethodHead, "/healthz", nil, http.StatusOK},
	} {
		if w := do(t, h, tc.method, tc.path, tc.body); w.Code != tc.want {
			t.Errorf("%s %s: %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
	// Chunked: no Content-Length, but a Transfer-Encoding.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
	req.TransferEncoding = []string{"chunked"}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked: %d", w.Code)
	}
}

// listen opens a loopback listener.
func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := obs.Listen(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestServe(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- obs.Serve(ctx, ln, obs.Handler(obs.NewRegistry(), obs.Health{Alive: time.Now, Window: time.Minute}), nil)
	}()
	if code, body := get(t, "http://"+ln.Addr().String()+"/healthz"); code != http.StatusOK || body != "ok\n" {
		t.Errorf("%d %q", code, body)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve didn't return after cancel")
	}
}

func TestServeClosedListener(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	_ = ln.Close()
	if err := obs.Serve(t.Context(), ln, http.NotFoundHandler(), nil); !errors.Is(err, obs.ErrServe) {
		t.Errorf("err = %v", err)
	}
}

func TestListenError(t *testing.T) {
	t.Parallel()
	if _, err := obs.Listen(t.Context(), "256.0.0.1:0"); !errors.Is(err, obs.ErrListen) {
		t.Errorf("err = %v", err)
	}
}

// TestServerErrorLog makes net/http log an error that quotes the request (a malformed header line holding a
// canary) and checks only the fixed line reaches the log.
func TestServerErrorLog(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	var logs syncBuffer
	l := obs.NewLogger(&logs, config.LevelDebug)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- obs.Serve(ctx, ln, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic("canary.rcpt@example.net") // net/http recovers and logs the value and a stack
		}), l)
	}()
	var d net.Dialer
	for range 3 { // three errors, one line: the rest are suppressed
		c, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		_, _ = io.ReadAll(c) // the server closes the connection after the panic
		_ = c.Close()
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve = %v", err)
	}
	out := logs.String()
	if strings.Contains(out, "canary") || strings.Contains(out, "goroutine") {
		t.Errorf("log leaks:\n%s", out)
	}
	if strings.Count(out, `"msg":"http server error`) != 1 {
		t.Errorf("want exactly one fixed line:\n%s", out)
	}
}

func TestPprof(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = obs.ServePprof(ctx, ln, nil) }()
	base := "http://" + ln.Addr().String() + "/debug/pprof/"
	for _, tc := range []struct {
		path string
		want int
	}{
		{"nope", http.StatusNotFound},
		{"", http.StatusNotFound}, // no index page
		{"cmdline", http.StatusNotFound},
		{"symbol", http.StatusNotFound},
		{"trace", http.StatusNotFound},
		{"profile?seconds=0", http.StatusBadRequest},
		{"profile?seconds=61", http.StatusBadRequest},
		{"profile?seconds=x", http.StatusBadRequest},
	} {
		if code, _ := get(t, base+tc.path); code != tc.want {
			t.Errorf("%s: %d, want %d", tc.path, code, tc.want)
		}
	}
	// Binary (gzipped protobuf) only, whatever debug asks for. The CPU profiler is process-wide, so this
	// test fails with 409 under go test -cpuprofile.
	for _, path := range []string{"heap", "heap?debug=1", "goroutine?debug=2", "allocs", "profile?seconds=1"} {
		code, body := get(t, base+path)
		if code != http.StatusOK || !strings.HasPrefix(body, "\x1f\x8b") {
			t.Errorf("%s: %d, body starts %q", path, code, body[:min(len(body), 16)])
		}
	}
	// The metrics endpoints aren't on the pprof listener.
	if code, _ := get(t, "http://"+ln.Addr().String()+"/metrics"); code != http.StatusNotFound {
		t.Errorf("/metrics on pprof: %d", code)
	}
}

type fakeListener struct {
	net.Listener
	addr   net.Addr
	closed bool
}

func (f *fakeListener) Addr() net.Addr { return f.addr }

func (f *fakeListener) Close() error { f.closed = true; return nil }

func TestPprofNotLoopback(t *testing.T) {
	t.Parallel()
	for _, a := range []net.Addr{
		&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 6060},
		&net.TCPAddr{IP: net.IPv6unspecified, Port: 6060},
		&net.UnixAddr{Name: "x", Net: "unix"},
	} {
		ln := &fakeListener{addr: a}
		if err := obs.ServePprof(t.Context(), ln, nil); !errors.Is(err, obs.ErrNotLoopback) || !ln.closed {
			t.Errorf("%v: err = %v, closed = %v", a, err, ln.closed)
		}
	}
}

// syncBuffer is a bytes.Buffer safe for the server goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// raw sends one raw HTTP/1.1 request on a new connection and returns the status line.
func raw(t *testing.T, addr, req string) string {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, req)
	b, _ := io.ReadAll(c)
	line, _, _ := strings.Cut(string(b), "\r\n")
	return line
}

func TestOptionsStar(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	go func() { _ = obs.Serve(t.Context(), ln, obs.Handler(obs.NewRegistry(), obs.Health{}), nil) }()
	line := raw(t, ln.Addr().String(), "OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(line, "HTTP/1.1 400 ") {
		t.Errorf("OPTIONS *: %q", line)
	}
}

func TestPprofHost(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	go func() { _ = obs.ServePprof(t.Context(), ln, nil) }()
	for host, want := range map[string]string{
		"127.0.0.1":             " 200 ",
		"localhost:6060":        " 200 ",
		"[::1]:6060":            " 200 ",
		"127.5.6.7":             " 200 ",
		"rebind.example.com":    " 403 ",
		"rebind.example.com:1":  " 403 ",
		"192.0.2.1":             " 403 ",
		"localhost.example.com": " 403 ",
	} {
		line := raw(t, ln.Addr().String(), "GET /debug/pprof/heap HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
		if !strings.Contains(line, want) {
			t.Errorf("Host %s: %q, want %q", host, line, want)
		}
	}
}

// TestConnectionLimit fills every connection slot with idle connections and checks a further request waits
// until one closes.
func TestConnectionLimit(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	go func() {
		_ = obs.Serve(t.Context(), ln, obs.Handler(obs.NewRegistry(), obs.Health{Alive: time.Now, Window: time.Minute}), nil)
	}()
	var d net.Dialer
	var held []net.Conn
	for range 64 {
		c, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	// Make sure the server has accepted all 64: each answers a request and stays open (keep-alive).
	for _, c := range held {
		_, _ = io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	extra, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extra.Close() }()
	_, _ = io.WriteString(extra, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	_ = extra.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := extra.Read(make([]byte, 1)); n != 0 {
		t.Fatal("65th connection served while 64 were open")
	}
	_ = held[0].Close()
	_ = extra.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, _ := io.ReadAll(extra)
	if !strings.HasPrefix(string(b), "HTTP/1.1 200 ") {
		t.Errorf("after a slot freed: %q", b)
	}
	for _, c := range held[1:] {
		_ = c.Close()
	}
}

// TestServeShutdownWithFullSlots holds every connection slot and checks Serve still returns within its
// shutdown timeout.
func TestServeShutdownWithFullSlots(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- obs.Serve(ctx, ln, obs.Handler(obs.NewRegistry(), obs.Health{Alive: time.Now, Window: time.Minute}), nil)
	}()
	var d net.Dialer
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for range 64 {
		c, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		_, _ = io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve = %v", err)
		}
	case <-time.After(8 * time.Second): // shutdownTimeout is 5 s; idle connections should go at once
		t.Fatal("Serve didn't return with every slot held")
	}
}

func TestHeaderLimit(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	go func() { _ = obs.Serve(t.Context(), ln, obs.Handler(obs.NewRegistry(), obs.Health{}), nil) }()
	big := "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Big: " + strings.Repeat("a", 16<<10) + "\r\nConnection: close\r\n\r\n"
	if line := raw(t, ln.Addr().String(), big); !strings.HasPrefix(line, "HTTP/1.1 431 ") {
		t.Errorf("16 KiB header: %q", line)
	}
}

// TestSlowHeaderClosed checks the server drops a client that never finishes its headers (ReadHeaderTimeout,
// 5 s), so slow clients can't hold the 64 slots.
func TestSlowHeaderClosed(t *testing.T) {
	t.Parallel()
	ln := listen(t)
	go func() { _ = obs.Serve(t.Context(), ln, obs.Handler(obs.NewRegistry(), obs.Health{}), nil) }()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "GET /healthz HTTP/1.1\r\n")
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(15 * time.Second))
	_, _ = io.ReadAll(c)
	if took := time.Since(start); took > 12*time.Second {
		t.Errorf("slow client held for %v", took)
	}
}
