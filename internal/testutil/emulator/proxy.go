// SPDX-License-Identifier: MIT

package emulator

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"html"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Action is what the proxy does with a request once any Delay has passed.
type Action int

// Actions.
const (
	// Forward passes the request to the emulator and its response back. It is the zero Action.
	Forward Action = iota
	// Respond answers with the Fault's Status, Header and Body; the emulator never sees the request.
	Respond
	// Drop closes the connection without a response; the emulator never sees the request.
	Drop
	// DropAfter forwards the request, so the emulator acts on it, then closes the connection without
	// passing the response on: the client can't tell whether the request took effect.
	DropAfter
	// Truncate forwards the request, passes on the status, the headers (Content-Length included) and the
	// first half of the body, then closes the connection. It needs a response with a Content-Length:
	// without one no body is sent, and the connection may close before the headers.
	Truncate
	// Stall forwards the request and passes on the status, the headers and the first half of the body, then
	// holds the rest for the Fault's Pause, or until the client hangs up or the proxy closes, as a stalled S3
	// stream would. Like Truncate it needs a Content-Length.
	Stall
)

// Fault is what the proxy does with one request. The zero Fault forwards it unchanged.
type Fault struct {
	// Delay holds the request this long first. A client that gives up meanwhile gets nothing.
	Delay time.Duration
	// Action is what happens after the delay.
	Action Action
	// Pause is how long Stall holds the second half of the body.
	Pause time.Duration
	// OnStall, if set, is called when Stall's pause begins: the first half of the body has been passed on. It
	// runs on the proxy's goroutine and must not block.
	OnStall func()
	// Status, Header and Body are the response for Respond; a zero Status means 500.
	Status int
	Header http.Header
	Body   []byte
	// DateOffset shifts the Date header of the response, forwarded or not, as a server whose clock is
	// that far ahead (or behind, when negative) would send it.
	DateOffset time.Duration
}

// SQSError is a Respond fault shaped like an SQS JSON-protocol error: the code in the body's __type and in
// X-Amzn-Query-Error, which the SDK reads (AWS: "Interpreting Amazon SQS JSON API responses").
func SQSError(status int, code string) Fault {
	fault := "Sender"
	if status >= http.StatusInternalServerError {
		fault = "Receiver"
	}
	body, err := json.Marshal(map[string]string{"__type": "com.amazonaws.sqs#" + code, "message": "injected by the test proxy"})
	if err != nil {
		panic(err) // a map of strings always marshals
	}
	return Fault{
		Action: Respond, Status: status, Body: body,
		Header: http.Header{
			"Content-Type":       {"application/x-amz-json-1.0"},
			"X-Amzn-Query-Error": {code + ";" + fault},
		},
	}
}

// S3Error is a Respond fault shaped like an S3 REST-XML error.
func S3Error(status int, code string) Fault {
	return Fault{
		Action: Respond, Status: status,
		Header: http.Header{"Content-Type": {"application/xml"}},
		Body: []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<Error><Code>" + html.EscapeString(code) +
			"</Code><Message>injected by the test proxy</Message></Error>"),
	}
}

// SQSOp returns the SQS operation a request calls, such as "ReceiveMessage", or "" for anything else.
func SQSOp(r *http.Request) string {
	op, ok := strings.CutPrefix(r.Header.Get("X-Amz-Target"), "AmazonSQS.")
	if !ok {
		return ""
	}
	return op
}

// Rule chooses the Fault for each request. The proxy calls it concurrently, and never after the test ends.
// It may read the method, URL and headers, but not the body.
type Rule func(r *http.Request) Fault

// SetFaults makes the proxy apply rule to every request from now on; nil forwards every request
// unchanged, as Start leaves it.
func (e *Emulator) SetFaults(rule Rule) {
	if rule == nil {
		e.proxy.rule.Store(nil)
		return
	}
	e.proxy.rule.Store(&rule)
}

type faultKey struct{}

// errDropped ends a DropAfter response in the reverse proxy's error handler, which drops the connection.
var errDropped = errors.New("emulator proxy: dropped after forwarding")

// errStallEnded ends a stalled body whose client hung up or whose proxy closed during the pause.
var errStallEnded = errors.New("emulator proxy: stalled body ended")

type proxy struct {
	addr  string
	roots *x509.CertPool
	caPEM []byte
	rule  atomic.Pointer[Rule]
	rp    *httputil.ReverseProxy
	tr    *http.Transport
	srv   *http.Server

	mu       sync.Mutex
	closed   bool
	done     chan struct{} // closed by close
	handlers sync.WaitGroup
	serving  sync.WaitGroup
}

// startProxy terminates PQ-only TLS on 127.0.0.1 and forwards each HTTP request to the emulator over a
// second PQ-only TLS connection, applying the fault rule on the way.
func startProxy(tb testing.TB, upstreamAddr string, upstream *tls.Config) *proxy {
	tb.Helper()
	cert, roots, caPEM := serverCert(tb)
	// No NextProtos, so clients speak HTTP/1.1 and every request has a connection of its own to drop.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: Groups,
	})
	if err != nil {
		tb.Fatal(err)
	}
	target := &url.URL{Scheme: "https", Host: upstreamAddr}
	p := &proxy{addr: ln.Addr().String(), roots: roots, caPEM: caPEM, done: make(chan struct{})}
	p.tr = &http.Transport{
		TLSClientConfig: upstream,
		// The client's own Accept-Encoding passes through; the proxy never decodes a body.
		DisableCompression: true,
		// A fresh upstream connection per request: one the emulator closed while idle would otherwise fail
		// a forwarded POST, which net/http can't resend, and add an attempt the test didn't inject.
		DisableKeepAlives: true,
		DialContext:       (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
	}
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host // the client signed this Host, so the emulator must see it
		},
		Transport: p.tr,
		// Flush every write, so a Truncate fault really sends half the body before the connection ends.
		FlushInterval:  -1,
		ModifyResponse: p.modifyResponse,
		// DropAfter, and any failure to reach the emulator, closes the connection: a client sees a network
		// failure, as it would from AWS, never a 502 that the proxy made up.
		ErrorHandler: func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) },
	}
	// A client that offers no ML-KEM group fails the handshake, before anything reaches the emulator.
	// Both leave ErrorLog nil, so they log to the test binary's stderr, which go test prints when the package
	// fails or with -v. They log only handshake and body-copy errors, never headers, URLs or bodies; keep it so.
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second}
	p.serving.Go(func() { _ = p.srv.Serve(ln) })
	tb.Cleanup(p.close)
	return p
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		panic(http.ErrAbortHandler)
	}
	p.handlers.Add(1)
	p.mu.Unlock()
	defer p.handlers.Done()

	var f Fault
	if rule := p.rule.Load(); rule != nil {
		f = (*rule)(r)
	}
	if f.Delay > 0 {
		// The server notices a client hanging up, which cancels r's context, only once the body is read.
		body, err := io.ReadAll(r.Body)
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		t := time.NewTimer(f.Delay)
		select {
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			panic(http.ErrAbortHandler)
		case <-p.done:
			t.Stop()
			panic(http.ErrAbortHandler)
		}
	}
	switch f.Action {
	case Drop:
		panic(http.ErrAbortHandler)
	case Respond:
		h := w.Header()
		maps.Copy(h, f.Header)
		h.Set("Date", time.Now().Add(f.DateOffset).UTC().Format(http.TimeFormat))
		w.WriteHeader(cmp.Or(f.Status, http.StatusInternalServerError))
		_, _ = w.Write(f.Body)
	case Forward, DropAfter, Truncate, Stall:
		p.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), faultKey{}, f)))
	}
}

// modifyResponse applies a forwarded request's fault to the emulator's response.
func (p *proxy) modifyResponse(resp *http.Response) error {
	f, _ := resp.Request.Context().Value(faultKey{}).(Fault)
	if f.DateOffset != 0 {
		date, err := http.ParseTime(resp.Header.Get("Date"))
		if err != nil {
			date = time.Now()
		}
		resp.Header.Set("Date", date.Add(f.DateOffset).UTC().Format(http.TimeFormat))
	}
	switch f.Action {
	case DropAfter:
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return errDropped
	case Truncate:
		// The reverse proxy aborts the connection when the body ends in an error.
		resp.Body = &truncated{rc: resp.Body, left: max(resp.ContentLength/2, 0)}
	case Stall:
		resp.Body = &stalled{
			rc: resp.Body, left: max(resp.ContentLength/2, 0), pause: f.Pause, onStall: f.OnStall,
			hangup: resp.Request.Context().Done(), done: p.done,
		}
	case Forward, Respond, Drop:
		// Respond and Drop never reach the emulator.
	}
	return nil
}

// truncated passes on the first left bytes of a body and then fails.
type truncated struct {
	rc   io.ReadCloser
	left int64
}

func (t *truncated) Read(b []byte) (int, error) {
	if t.left <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if int64(len(b)) > t.left {
		b = b[:t.left]
	}
	n, err := t.rc.Read(b)
	t.left -= int64(n)
	return n, err
}

func (t *truncated) Close() error { return t.rc.Close() }

// stalled passes on the first left bytes of a body, holds the rest for pause, then passes it on.
type stalled struct {
	rc      io.ReadCloser
	left    int64
	pause   time.Duration
	onStall func()
	paused  bool
	hangup  <-chan struct{} // the request's context ending: the client hung up
	done    <-chan struct{} // the proxy closing
}

func (s *stalled) Read(b []byte) (int, error) {
	if s.left <= 0 && !s.paused {
		s.paused = true
		if s.onStall != nil {
			s.onStall()
		}
		t := time.NewTimer(s.pause)
		defer t.Stop()
		select {
		case <-t.C:
		case <-s.hangup:
			return 0, errStallEnded
		case <-s.done:
			return 0, errStallEnded
		}
	}
	if !s.paused && int64(len(b)) > s.left {
		b = b[:s.left]
	}
	n, err := s.rc.Read(b)
	if !s.paused {
		s.left -= int64(n)
	}
	return n, err
}

func (s *stalled) Close() error { return s.rc.Close() }

// close stops the proxy and waits for every request in progress, so no Rule runs after the test.
func (p *proxy) close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	close(p.done) // ends delays
	// Closing the connections ends upstream calls in progress.
	_ = p.srv.Close()
	p.handlers.Wait()
	p.serving.Wait()
	p.tr.CloseIdleConnections()
}
