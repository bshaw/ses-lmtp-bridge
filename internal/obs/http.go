// SPDX-License-Identifier: MIT

package obs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"runtime/pprof"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Errors.
var (
	// ErrNotLoopback is returned when the pprof listener isn't on a loopback address (design §5.3).
	ErrNotLoopback = errors.New("obs: pprof must listen on a loopback address")
	// ErrListen is returned, wrapping the cause, when a listener can't be opened.
	ErrListen = errors.New("obs: listen failed")
)

// Health decides /healthz and /readyz (design §7).
type Health struct {
	// Alive returns the time of the last successful ReceiveMessage or heartbeat (queue.Alive). /healthz fails
	// once it's more than Window old, when it's more than Window in the future (the wall clock stepped back,
	// so its age says nothing), or when Alive is nil.
	Alive  func() time.Time
	Window time.Duration
	// Ready reports whether the process started with a valid config. Nil means ready.
	Ready func() bool
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

func (h Health) live() bool {
	if h.Alive == nil {
		return false
	}
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	age := now().Sub(h.Alive())
	return age <= h.Window && age >= -h.Window
}

func (h Health) ready() bool { return h.Ready == nil || h.Ready() }

// Handler serves /metrics, /healthz and /readyz, GET (and so HEAD) only; other methods get 405 and other
// paths 404. A request with a body gets 413: none of these takes one.
func Handler(reg *Registry, h Health) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		var b bytes.Buffer
		_, _ = reg.WriteTo(&b) // a bytes.Buffer doesn't fail
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(b.Len()))
		_, _ = w.Write(b.Bytes())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { status(w, h.live()) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) { status(w, h.ready()) })
	return noBody(mux)
}

func status(w http.ResponseWriter, ok bool) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("unavailable\n"))
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

// noBody refuses requests that carry a body, and caps what a handler could read anyway at zero.
func noBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
			w.Header().Set("Connection", "close")
			http.Error(w, "request body not allowed", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 0)
		next.ServeHTTP(w, r)
	})
}

// Listen opens a TCP listener on addr.
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrListen, err)
	}
	return ln, nil
}

// Server timeouts. The endpoints are tiny, so these are generous and still bound a slow client.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 15 * time.Second
	// maxConns bounds open connections, so a client can't use up the descriptors LMTP and AWS need.
	maxConns        = 64
	maxHeaderBytes  = 8 << 10
	shutdownTimeout = 5 * time.Second
	// pprofWriteTimeout leaves room for a CPU profile of up to maxProfile.
	pprofWriteTimeout = maxProfile + 30*time.Second
	maxProfile        = 60 * time.Second
)

// Serve serves h on ln until ctx is done, then shuts down, giving requests in flight a few seconds. It
// returns nil after a shutdown and ErrServe if serving fails. It always closes ln. net/http's own error log (which can quote
// request data) is replaced by one fixed line at warn level.
func Serve(ctx context.Context, ln net.Listener, h http.Handler, l *Logger) error {
	return serve(ctx, ln, h, l, writeTimeout)
}

// ErrServe is returned when an HTTP server stops for a reason other than shutdown.
var ErrServe = errors.New("obs: http server failed")

func serve(ctx context.Context, ln net.Listener, h http.Handler, l *Logger, wt time.Duration) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      wt,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		// Otherwise the server answers OPTIONS * itself, before any handler.
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     log.New(errorLog{ctx: ctx, l: l, last: new(atomic.Int64), now: time.Now}, "", 0),
		BaseContext:                  func(net.Listener) context.Context { return ctx },
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(limitListener(ln, maxConns)) }()
	select {
	case err := <-done:
		_ = srv.Close()
		return fmt.Errorf("%w: %w", ErrServe, err)
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("%w: %w", ErrServe, err)
	}
	return nil
}

// errorLog turns net/http's error lines into one fixed message, because a line can quote request data. A
// client can make net/http log on every request (a query with a semicolon, for example), so the message is
// written at most once per errorLogEvery.
type errorLog struct {
	ctx  context.Context // the server's error log has no context of its own
	l    *Logger
	last *atomic.Int64 // UnixNano of the last line written
	now  func() time.Time
}

const errorLogEvery = time.Minute

func (e errorLog) Write(p []byte) (int, error) {
	now := e.now().UnixNano()
	if last := e.last.Load(); (last == 0 || now-last >= int64(errorLogEvery)) && e.last.CompareAndSwap(last, now) {
		e.l.Warn(e.ctx, "http server error (further ones suppressed for a minute)")
	}
	return len(p), nil
}

// ServePprof serves CPU and runtime profiles, in pprof's binary format only, on ln, which must be a loopback
// listener (design §5.3): /debug/pprof/profile?seconds=N (1 to 60, default 30) and /debug/pprof/<name> for
// each runtime profile (heap, goroutine, allocs, block, mutex, threadcreate). It never shares the metrics
// listener, and it always closes ln.
func ServePprof(ctx context.Context, ln net.Listener, l *Logger) error {
	a, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !a.IP.IsLoopback() {
		_ = ln.Close()
		return ErrNotLoopback
	}
	return serve(ctx, ln, pprofHandler(), l, pprofWriteTimeout)
}

// loopbackHost refuses a request whose Host isn't localhost or a loopback IP, so a page that rebinds its own
// name to 127.0.0.1 can't read profiles through the operator's browser.
func loopbackHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// limitListener accepts at most n connections at a time; Accept waits for one to close. Closing the listener
// ends that wait, because net/http's Shutdown waits for Accept to return before it closes idle connections.
func limitListener(ln net.Listener, n int) net.Listener {
	return &limited{Listener: ln, sem: make(chan struct{}, n), done: make(chan struct{})}
}

type limited struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func (l *limited) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitedConn{Conn: c, release: sync.OnceFunc(func() { <-l.sem })}, nil
}

func (l *limited) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitedConn struct {
	net.Conn
	release func()
}

// Close closes the connection, then frees its slot, so there are never more than maxConns open.
func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// CloseWrite passes through to the TCP connection: net/http half-closes before closing after an error reply
// (431, 413), so the client reads the reply instead of a reset.
func (c *limitedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func pprofHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /debug/pprof/profile", cpuProfile)
	mux.HandleFunc("GET /debug/pprof/{name}", func(w http.ResponseWriter, r *http.Request) {
		p := pprof.Lookup(r.PathValue("name"))
		if p == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_ = p.WriteTo(w, 0)
	})
	return loopbackHost(noBody(mux))
}

func cpuProfile(w http.ResponseWriter, r *http.Request) {
	d := 30 * time.Second
	if s := r.URL.Query().Get("seconds"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || time.Duration(n)*time.Second > maxProfile {
			http.Error(w, "seconds must be 1 to 60", http.StatusBadRequest)
			return
		}
		d = time.Duration(n) * time.Second
	}
	var b bytes.Buffer
	if err := pprof.StartCPUProfile(&b); err != nil {
		http.Error(w, "a CPU profile is already running", http.StatusConflict)
		return
	}
	t := time.NewTimer(d)
	select {
	case <-t.C:
	case <-r.Context().Done():
		t.Stop()
	}
	pprof.StopCPUProfile()
	if r.Context().Err() != nil {
		http.Error(w, "profile interrupted", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(b.Bytes())
}
