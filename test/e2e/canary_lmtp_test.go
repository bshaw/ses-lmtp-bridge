// SPDX-License-Identifier: MIT

//go:build e2e

package e2e

import (
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/dovecot"
)

// largeCanary is canaryMail(id) padded to at least n bytes with lines that each hold the body canary, so any
// slice of the body, such as the bytes around a cut, holds one.
func largeCanary(id string, n int) string {
	var b strings.Builder
	b.WriteString(canaryMail(id))
	for b.Len() < n {
		b.WriteString("filler " + canaryText + "\r\n")
	}
	return b.String()
}

// Messages too large for the server or the configuration go to the DLQ as too_large, with the canaries kept out
// of every output (design §3.5, §5.2). The limits profile advertises SIZE 1024: a 2 KiB message is refused
// against it at MAIL, and an 8 KiB one is over MAX_MESSAGE_BYTES, refused from its ContentLength before any LMTP
// traffic.
func TestCanaryTooLarge(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.Limits, false)
	e.startBridge("MAX_MESSAGE_BYTES=4096")
	alice := []string{"alice@example.com"}
	sizes := map[string]int{"e2ecanaryoversize": 2 << 10, "e2ecanaryovermax": 8 << 10}
	for id, n := range sizes {
		e.putCanary(id, largeCanary(id, n), "", nil)
		e.notify("Received", id, alice, "PASS", "PASS")
	}
	got, attrs := e.drainDLQ(len(sizes))
	want := []string{"e2ecanaryovermax too_large", "e2ecanaryoversize too_large"}
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Errorf("DLQ entries (SES message ID, reason) = %q, want %q", got, want)
	}
	// Only the message under MAX_MESSAGE_BYTES reached Dovecot, and it ended at MAIL.
	if n := e.metric(`seslmtp_lmtp_failures_total{stage="mail",reason="too_large"}`); n != 1 {
		t.Errorf("LMTP too_large failures at MAIL = %v, want 1", n)
	}
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 0 {
		t.Errorf("alice has %d messages, want 0", n)
	}
	outs := e.surfaces(attrs)
	for id := range sizes {
		outs["tags of "+id] = e.checkTags(id, "")
	}
	e.checkCanaries(outs, "e2ecanaryovermax", []string{canaryH8(alice...)})
}

// cutter stands between the bridge and Dovecot. It hands the bridge's nth LMTP connection to the nth handler
// of its plan, and later ones to rest; with no rest, it stops listening after the last handler, so the next
// dial is refused (unless a parallel test binds the freed port meanwhile, a rare flake that fails the test
// rather than passing it).
type cutter struct {
	t        *testing.T
	l        net.Listener
	upstream string
	plan     []func(net.Conn)
	rest     func(net.Conn)
	accepted atomic.Int32
	wg       sync.WaitGroup // the handlers, so none reports after the test ends
}

// cutAfter is far past the TLS handshake and the envelope, and far short of the 4 MiB message, so the reset
// comes mid-body.
const cutAfter = 64 << 10

// startCutter starts a cutter; plan returns its handlers and rest, given the cutter whose methods they use.
func startCutter(t *testing.T, upstream string, plan func(c *cutter) ([]func(net.Conn), func(net.Conn))) *cutter {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &cutter{t: t, l: l, upstream: upstream}
	c.plan, c.rest = plan(c)
	// Registered before the bridge's cleanup, so it runs after the bridge has gone and the handlers have
	// returned.
	t.Cleanup(func() {
		_ = l.Close()
		c.wg.Wait()
	})
	c.wg.Go(c.serve)
	return c
}

func (c *cutter) addr() string { return c.l.Addr().String() }

func (c *cutter) serve() {
	for {
		conn, err := c.l.Accept()
		if err != nil {
			return // closed
		}
		n := int(c.accepted.Add(1))
		switch {
		case n <= len(c.plan):
			h := c.plan[n-1]
			c.wg.Go(func() { h(conn) })
			if n == len(c.plan) && c.rest == nil {
				_ = c.l.Close() // nothing listening from now on
				return
			}
		case c.rest != nil:
			c.wg.Go(func() { c.rest(conn) })
		default:
			c.t.Errorf("unplanned connection %d", n)
			_ = conn.Close()
		}
	}
}

// dial connects to Dovecot and copies its side of the session to conn.
func (c *cutter) dial(conn net.Conn) (net.Conn, bool) {
	up, ok := c.dialOnly()
	if ok {
		c.wg.Go(func() { _, _ = io.Copy(conn, up) })
	}
	return up, ok
}

// dialOnly connects to Dovecot.
func (c *cutter) dialOnly() (net.Conn, bool) {
	var d net.Dialer
	up, err := d.DialContext(c.t.Context(), "tcp", c.upstream)
	if err != nil {
		c.t.Errorf("dial Dovecot: %v", err)
		return nil, false
	}
	return up, true
}

// relay relays conn to Dovecot untouched.
func (c *cutter) relay(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	up, ok := c.dial(conn)
	if !ok {
		return
	}
	defer func() { _ = up.Close() }()
	_, _ = io.Copy(up, conn)
}

// resetMidBody relays conn to Dovecot until the bridge has sent cutAfter bytes, then resets the bridge's
// connection and closes Dovecot's.
func (c *cutter) resetMidBody(conn net.Conn) {
	defer func() {
		if tc, ok := conn.(*net.TCPConn); !ok || tc.SetLinger(0) != nil { // RST, not FIN
			c.t.Error("can't set the bridge's connection to reset on close")
		}
		_ = conn.Close()
	}()
	up, ok := c.dial(conn)
	if !ok {
		return
	}
	defer func() { _ = up.Close() }()
	if n, err := io.CopyN(up, conn, cutAfter); err != nil {
		c.t.Errorf("the bridge stopped sending after %d bytes (%v), want at least %d", n, err, cutAfter)
	}
}

// TLS record content types (RFC 8446 §5.1).
const (
	recordHandshake = 22
	recordAppData   = 23
)

// closeBeforeGreeting relays the bridge's TLS records to Dovecot until its first application_data record, the
// client Finished, which it reads and drops, and closes both connections. The bridge's handshake has completed,
// Dovecot's hasn't, so no greeting comes: the bridge's read of the greeting meets an EOF. Reading the whole
// record matters: closing a socket with unread data sends a reset instead.
func (c *cutter) closeBeforeGreeting(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	up, ok := c.dial(conn)
	if !ok {
		return
	}
	defer func() { _ = up.Close() }()
	hdr := make([]byte, 5)
	for first := true; ; first = false {
		if _, err := io.ReadFull(conn, hdr); err != nil {
			c.t.Errorf("read TLS record header: %v", err)
			return
		}
		if first && hdr[0] != recordHandshake {
			c.t.Errorf("first record has content type %d, want a handshake (%d)", hdr[0], recordHandshake)
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
		if _, err := io.ReadFull(conn, body); err != nil {
			c.t.Errorf("read TLS record: %v", err)
			return
		}
		if hdr[0] == recordAppData {
			return
		}
		if _, err := up.Write(append(hdr, body...)); err != nil {
			c.t.Errorf("relay TLS record: %v", err)
			return
		}
	}
}

// Connection failures at three points of the session (a reset mid-body, an EOF where the greeting should be,
// a refused dial) are temporary: the message is retried until SQS moves it to the DLQ, Dovecot stores nothing,
// and the canaries stay out of every output on these paths too (design §3.5, §5.2).
func TestCanaryConnection(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.Default, false)
	cut := startCutter(t, e.dc.Addr, func(ct *cutter) ([]func(net.Conn), func(net.Conn)) {
		return []func(net.Conn){ct.resetMidBody, ct.closeBeforeGreeting}, nil
	})
	e.startBridge("LMTP_ADDR=" + cut.addr())
	c := canaryCase{id: "e2ecanaryconn", recipients: []string{"alice@example.com"}}
	e.putCanary(c.id, largeCanary(c.id, 4<<20), "", nil)
	e.notify("Received", c.id, c.recipients, "PASS", "PASS")

	got, attrs := e.drainDLQ(1)
	if !slices.Equal(got, []string{" "}) {
		t.Errorf("DLQ entries = %q, want SQS's own move, without bridge attributes", got)
	}
	for _, stage := range []string{"body", "greeting", "connect"} {
		series := `seslmtp_lmtp_failures_total{stage="` + stage + `",reason="connection"}`
		if n := e.metric(series); n != 1 {
			t.Errorf("%s = %v, want 1", series, n)
		}
	}
	if n := cut.accepted.Load(); n != 2 {
		t.Errorf("cutter accepted %d connections, want 2", n)
	}
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 0 {
		t.Errorf("alice has %d messages, want 0", n)
	}
	outs := e.surfaces(attrs)
	outs["tags of "+c.id] = e.checkTags(c.id, "") // nothing delivered, nothing recorded
	e.checkCanaries(outs, `"stage":"connect"`, []string{canaryH8(c.recipients...)})
}

// dropReplies returns a handler that relays conn to Dovecot whole until the bridge has sent at least size bytes,
// the message's own size, so the final "." can follow at any moment. Dovecot sends nothing between its 354 and
// its replies to the ".", so the first bytes it sends after that are those replies: the handler drops them and
// closes the bridge's connection, whose read of the replies meets an EOF after it committed.
func (c *cutter) dropReplies(size int64) func(net.Conn) {
	return func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		up, ok := c.dialOnly()
		if !ok {
			return
		}
		defer func() { _ = up.Close() }()
		var sent atomic.Int64
		c.wg.Go(func() {
			_, _ = io.Copy(countingWriter{up, &sent}, conn)
			_ = up.Close() // the bridge's side ended: stop waiting for Dovecot
		})
		buf := make([]byte, 32<<10)
		for {
			n, err := up.Read(buf)
			if n > 0 && sent.Load() >= size {
				return // the replies to "." are dropped, and the deferred Close sends the bridge a FIN
			}
			if n > 0 {
				if _, err := conn.Write(buf[:n]); err != nil {
					c.t.Errorf("relay to the bridge: %v", err)
					return
				}
			}
			if err != nil {
				c.t.Errorf("Dovecot's side ended before the replies to the final dot: %v", err)
				return
			}
		}
	}
}

// countingWriter adds the bytes it is given to n before writing them, so the count can't lag behind a reply
// to bytes that have already gone through.
type countingWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (w countingWriter) Write(p []byte) (int, error) {
	w.n.Add(int64(len(p)))
	return w.w.Write(p)
}

// An EOF after the final "." and before the replies (design §3.5) is temporary, and the attempt is committed:
// Dovecot may have stored the message, and here it has. The retry delivers it again, so alice ends with two
// copies (at least once, never lost), and the message completes. The canaries stay out of every output on this
// path too; under retain the kept object's state tag is read.
func TestCanaryAfterDot(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.Default, false)
	c := canaryCase{id: "e2ecanarydot", recipients: []string{"alice@example.com"}}
	// Far larger than the TLS handshake and the envelope, so reaching its size means the body is under way.
	body := largeCanary(c.id, 64<<10)
	cut := startCutter(t, e.dc.Addr, func(ct *cutter) ([]func(net.Conn), func(net.Conn)) {
		return []func(net.Conn){ct.dropReplies(int64(len(body)))}, ct.relay
	})
	e.startBridge("LMTP_ADDR="+cut.addr(), "COMPLETION_POLICY=retain")
	e.putCanary(c.id, body, "", nil)
	e.notify("Received", c.id, c.recipients, "PASS", "PASS")

	e.waitFor("the retry to complete", time.Minute, func() bool { return e.metric(completed) == 1 })
	if n := e.metric(`seslmtp_lmtp_failures_total{stage="dot",reason="connection"}`); n != 1 {
		t.Errorf("LMTP connection failures after the dot = %v, want 1", n)
	}
	if n := cut.accepted.Load(); n != 2 {
		t.Errorf("cutter accepted %d connections, want 2", n)
	}
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 2 {
		t.Errorf("alice has %d messages, want 2: the uncertain delivery and the retry's", n)
	}
	if v, f := e.queueDepth(e.dlqURL); v+f != 0 {
		t.Errorf("DLQ holds %d messages, want 0", v+f)
	}
	outs := e.surfaces("")
	outs["tags of "+c.id] = e.checkTags(c.id, "seslmtp-state=delivered")
	e.checkCanaries(outs, `"committed":true`, []string{canaryH8(c.recipients...)})
}
