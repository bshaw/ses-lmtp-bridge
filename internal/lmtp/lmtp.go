// SPDX-License-Identifier: MIT

// Package lmtp delivers one message over LMTP (RFC 2033) and reports a result per recipient (design §3.5).
//
// It is written on the standard library so that per-recipient semantics stay explicit. The client only
// speaks TLS 1.3 with ML-KEM hybrid key exchange (invariant 6), drops reply text as it parses (invariant
// 1), never sends a byte past the declared SIZE, and sends the final "." only once the body has ended with a
// bare io.EOF and while the context is still live (invariant 5). After the ".", it reads the replies on its
// own deadline, whatever happens to the context.
package lmtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
	"github.com/bshaw/ses-lmtp-bridge/internal/pqtls"
)

// TLSMode selects implicit TLS or STARTTLS. There is no plaintext mode (design §5.1).
type TLSMode uint8

// TLS modes.
const (
	ImplicitTLS TLSMode = iota
	StartTLS
)

// Config configures a [Client].
type Config struct {
	Addr string // host:port
	Mode TLSMode

	RootCAs      *x509.CertPool // nil: the system roots
	ServerName   string         // "": the host part of Addr
	Groups       []tls.CurveID  // a subset of AllowedGroups; empty: pqtls.DefaultGroups
	Certificates []tls.Certificate

	HeloName string // the LHLO domain

	ConnectTimeout time.Duration // TCP connect and TLS handshake
	CommandTimeout time.Duration // each command and its reply
	DataTimeout    time.Duration // the DATA payload, plus declared size / MinDataRate
	MinDataRate    int64         // bytes per second
	// PostDotTimeout bounds reading the replies after the final ".". It is part of the caller's own
	// post-"." budget (design §3.6 step 2, POST_DOT_TIMEOUT), which must leave time to record the results.
	PostDotTimeout time.Duration

	// QuotaPermanent makes a 5xx quota reply (x.2.2, or a basic 552 outside MAIL) permanent. A 4xx is
	// always temporary.
	QuotaPermanent bool

	// Dial replaces net.Dialer, for tests.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Configuration errors.
var (
	ErrConfigAddr     = errors.New("lmtp: invalid address, want host:port")
	ErrConfigMode     = errors.New("lmtp: invalid TLS mode")
	ErrConfigHelo     = errors.New("lmtp: invalid LHLO name")
	ErrConfigTimeouts = errors.New("lmtp: timeouts and the minimum data rate must be positive")
)

// Client delivers messages. It holds no connection: each Deliver call uses its own, so a Client is safe
// for concurrent use.
type Client struct {
	cfg    Config
	groups []tls.CurveID
	tls    *tls.Config
}

// New validates cfg and returns a Client.
func New(cfg Config) (*Client, error) {
	host, _, err := net.SplitHostPort(cfg.Addr)
	switch {
	case err != nil, host == "":
		return nil, ErrConfigAddr
	case cfg.Mode != ImplicitTLS && cfg.Mode != StartTLS:
		return nil, ErrConfigMode
	case !validHelo(cfg.HeloName):
		return nil, ErrConfigHelo
	case cfg.ConnectTimeout <= 0, cfg.CommandTimeout <= 0, cfg.DataTimeout <= 0, cfg.PostDotTimeout <= 0,
		cfg.MinDataRate <= 0:
		return nil, ErrConfigTimeouts
	}
	groups := cfg.Groups
	if len(groups) == 0 {
		groups = pqtls.DefaultGroups()
	}
	if err := pqtls.CheckGroups(groups); err != nil {
		return nil, fmt.Errorf("lmtp: %w", err)
	}
	groups = slices.Clone(groups)
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	if cfg.Dial == nil {
		cfg.Dial = (&net.Dialer{}).DialContext
	}
	return &Client{cfg: cfg, groups: groups, tls: tlsConfig(&cfg, groups)}, nil
}

// validHelo accepts a domain of LDH labels (RFC 5321 §4.1.1.1).
func validHelo(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	label := 0
	for i := range len(s) {
		c := s[i]
		switch {
		case c == '.':
			if label == 0 || s[i-1] == '-' {
				return false
			}
			label = 0
			continue
		case c == '-':
			if label == 0 {
				return false
			}
		case !isDigit(c) && (c|0x20 < 'a' || c|0x20 > 'z'):
			return false
		}
		if label++; label > 63 {
			return false
		}
	}
	return label > 0 && s[len(s)-1] != '-'
}

// Message is one delivery request.
type Message struct {
	Sender     address.Address // address.Null() for MAIL FROM:<>
	Recipients []address.Address
	// Body is read until io.EOF. The client checks ctx between reads but can't interrupt one, so the
	// caller must bound each read itself, for example by fetching the object with the same context.
	Body io.Reader
	// BodySize is the size to declare for Body: the object's ContentLength, or a MeasuredSize from an
	// earlier attempt. The trace header, if any, is added to it.
	BodySize int64
	TraceID  string // the X-SES-Bridge-Id value, [a-z0-9]+; "" adds no header
}

// MaxBodySize bounds Message.BodySize, far above any real message, so that size arithmetic can't overflow.
const MaxBodySize = 1 << 40

// Message errors. They never include the values.
var (
	ErrNoRecipients = errors.New("lmtp: no recipients")
	ErrSender       = errors.New("lmtp: invalid sender")
	ErrRecipient    = errors.New("lmtp: invalid recipient")
	ErrBody         = errors.New("lmtp: no body, or a size below 0 or over MaxBodySize")
	ErrTraceID      = errors.New("lmtp: trace ID must be 1 to 128 of [a-z0-9]")
)

// traceHeader validates m and returns the trace header line, if any.
func (m *Message) traceHeader() ([]byte, error) {
	switch {
	case len(m.Recipients) == 0:
		return nil, ErrNoRecipients
	case !m.Sender.IsValid():
		return nil, ErrSender
	case m.Body == nil, m.BodySize < 0, m.BodySize > MaxBodySize:
		return nil, ErrBody
	}
	for _, r := range m.Recipients {
		if !r.IsValid() || r.IsNull() {
			return nil, ErrRecipient
		}
	}
	if m.TraceID == "" {
		return nil, nil
	}
	if len(m.TraceID) > 128 {
		return nil, ErrTraceID
	}
	for i := range len(m.TraceID) {
		if c := m.TraceID[i]; !isDigit(c) && (c < 'a' || c > 'z') {
			return nil, ErrTraceID
		}
	}
	return []byte("X-SES-Bridge-Id: " + m.TraceID + "\r\n"), nil
}

// Delivery is the result of one attempt.
type Delivery struct {
	// Recipients holds one result per Message.Recipients index.
	Recipients []Result
	// Committed reports that the final "." was sent, or its write attempted. From then on the server may
	// have delivered, so the results must be recorded whatever happens to the caller's context.
	Committed bool
	// Group is the negotiated TLS key exchange, or 0 if no handshake completed.
	Group tls.CurveID
	// MeasuredSize is set when the body was larger than declared (ReasonSizeOverflow): the exact body
	// size, after CRLF conversion and without the trace header, to declare next time.
	MeasuredSize int64
	// Err says why the transaction ended early for every recipient still pending, if it did.
	Err error
}

// Deliver runs one LMTP transaction on a new connection. It never returns early without a result for every
// recipient. Cancelling ctx before the final "." aborts the transaction without committing it; after the
// ".", ctx is ignored and the replies are read within PostDotTimeout.
//
// A shutdown bound is ctx ending (invariant 5): the "." isn't sent once ctx has ended, and ctx ending,
// or reaching its deadline, during the write carrying the "." cuts that write short. The delivery then
// counts as committed, with a temporary result.
func (c *Client) Deliver(ctx context.Context, m Message) Delivery {
	d := Delivery{Recipients: make([]Result, len(m.Recipients))}
	t := &txn{c: c, m: &m, d: &d, done: make([]bool, len(m.Recipients)), ctx: ctx}
	header, err := m.traceHeader()
	if err != nil {
		t.fail(Result{Reason: ReasonInvalidMessage}, err)
		return d
	}
	t.run(ctx, header)
	return d
}

// txn is one transaction's state.
type txn struct {
	c    *Client
	m    *Message
	d    *Delivery
	done []bool // the recipient's result is final

	raw  net.Conn // deadlines are set here; they apply through TLS too
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	caps caps

	ctx       context.Context // the caller's, for this Deliver call
	mu        sync.Mutex
	cancelled bool
}

// fail gives every recipient without a final result the result r, and records the first such failure.
func (t *txn) fail(r Result, err error) {
	for i := range t.d.Recipients {
		if !t.done[i] {
			t.d.Recipients[i], t.done[i] = r, true
		}
	}
	if t.d.Err == nil {
		t.d.Err = &Error{Result: r, err: err}
	}
}

// failIO records a network error at stage. Before the ".", an error once the context has ended is an abort,
// reported with the context's cause. The context is checked as well as the flag, because I/O that takes the
// context itself (dial, handshake) can see it end before the cancellation hook has run.
func (t *txn) failIO(stage Stage, err error) {
	if !t.d.Committed && (t.isCancelled() || t.ctx.Err() != nil) {
		t.fail(Result{Reason: ReasonAborted, Stage: stage}, context.Cause(t.ctx))
		return
	}
	t.fail(Result{Reason: ReasonConnection, Stage: stage}, err)
}

// failReply records a failure to read a reply: a protocol error, or a network error.
func (t *txn) failReply(stage Stage, err error) {
	if errors.Is(err, errLineTooLong) || errors.Is(err, errTooManyLines) || errors.Is(err, errMalformed) ||
		errors.Is(err, errCodeMismatch) {
		t.fail(Result{Reason: ReasonProtocol, Stage: stage}, err)
		return
	}
	t.failIO(stage, err)
}

func (t *txn) cancel() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cancelled = true
	_ = t.raw.SetDeadline(time.Unix(1, 0)) // In the past: every pending and later I/O fails.
}

func (t *txn) isCancelled() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cancelled
}

// arm sets the I/O deadline d from now, unless the context has ended: then the deadline stays in the past,
// so the next I/O fails and failIO reports the abort.
func (t *txn) arm(d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.cancelled {
		_ = t.raw.SetDeadline(time.Now().Add(d))
	}
}

func (t *txn) run(ctx context.Context, header []byte) {
	dctx, cancel := context.WithTimeout(ctx, t.c.cfg.ConnectTimeout)
	raw, err := t.c.cfg.Dial(dctx, "tcp", t.c.cfg.Addr)
	cancel()
	if err != nil {
		t.failIO(StageConnect, err)
		return
	}
	t.raw, t.conn = raw, raw
	// Close the TCP connection, not the TLS layer: close_notify adds nothing to LMTP, which frames its own
	// data, and sending it could block on a server that has stopped reading.
	defer func() { _ = raw.Close() }()
	hookDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		t.cancel()
		close(hookDone)
	})
	defer stop()

	if !t.open(ctx) || !t.envelope(header) {
		return
	}
	accepted, ok := t.recipients()
	if !ok {
		return
	}
	if len(accepted) == 0 {
		t.quietly("RSET")
		t.quit()
		return
	}
	if !t.data(header) {
		return
	}
	if !t.commit(ctx, stop, hookDone) {
		return
	}
	t.replies(accepted)
}

// open runs the TLS handshake (implicit or STARTTLS), the greeting and LHLO.
func (t *txn) open(ctx context.Context) bool {
	if t.c.cfg.Mode == ImplicitTLS {
		if !t.handshake(ctx, StageConnect) {
			return false
		}
	} else {
		t.setConn(t.raw)
	}
	t.arm(t.c.cfg.CommandTimeout)
	rp, err := readReply(t.r, false, nil)
	if err != nil {
		t.failReply(StageGreeting, err)
		return false
	}
	if rp.code != 220 {
		t.fail(Result{Reason: ReasonSession, Stage: StageGreeting, Code: rp.code}, nil)
		return false
	}
	if !t.lhlo() {
		return false
	}
	if t.c.cfg.Mode == ImplicitTLS {
		return true
	}
	if !t.caps.startTLS {
		t.fail(Result{Reason: ReasonTLSPolicy, Stage: StageStartTLS}, errNoStartTLS)
		return false
	}
	rp, ok := t.command(StageStartTLS, "STARTTLS")
	switch {
	case !ok:
		return false
	case rp.code != 220:
		t.fail(Result{Reason: ReasonSession, Stage: StageStartTLS, Code: rp.code}, nil)
		return false
	case t.r.Buffered() > 0:
		// Bytes sent before the handshake could be injected commands (CVE-2011-0411 style).
		t.fail(Result{Reason: ReasonProtocol, Stage: StageStartTLS}, errBuffered)
		return false
	}
	return t.handshake(ctx, StageStartTLS) && t.lhlo()
}

var (
	errWrongClass = errors.New("lmtp: reply of the wrong class")
	errNoStartTLS = errors.New("lmtp: server does not offer STARTTLS")
	errBuffered   = errors.New("lmtp: data received before the TLS handshake")
)

func (t *txn) setConn(c net.Conn) {
	t.conn = c
	t.r = bufio.NewReaderSize(c, 4096)
	t.w = bufio.NewWriterSize(c, 32<<10)
}

func (t *txn) handshake(ctx context.Context, stage Stage) bool {
	t.arm(t.c.cfg.ConnectTimeout)
	tc := tls.Client(t.raw, t.c.tls)
	err := tc.HandshakeContext(ctx)
	if err == nil {
		err = pqtls.Check(tc.ConnectionState(), t.c.groups)
	}
	if err != nil {
		if reason := handshakeReason(err); reason != ReasonConnection {
			t.fail(Result{Reason: reason, Stage: stage}, err)
		} else {
			t.failIO(stage, err)
		}
		return false
	}
	t.d.Group = tc.ConnectionState().CurveID
	t.setConn(tc)
	return true
}

// lhlo sends LHLO and records the capabilities, replacing any earlier ones (RFC 3207 §4.2).
func (t *txn) lhlo() bool {
	t.caps = caps{}
	if !t.send(StageLHLO, "LHLO "+t.c.cfg.HeloName) {
		return false
	}
	rp, err := readReply(t.r, false, &t.caps)
	if err != nil {
		t.failReply(StageLHLO, err)
		return false
	}
	if rp.code != 250 {
		t.fail(Result{Reason: ReasonSession, Stage: StageLHLO, Code: rp.code}, nil)
		return false
	}
	return true
}

// send writes one command line, with the command deadline.
func (t *txn) send(stage Stage, line string) bool {
	t.arm(t.c.cfg.CommandTimeout)
	_, err := t.w.WriteString(line + "\r\n")
	if err == nil {
		err = t.w.Flush()
	}
	if err != nil {
		t.failIO(stage, err)
		return false
	}
	return true
}

// command sends a command and reads its reply.
func (t *txn) command(stage Stage, line string) (reply, bool) {
	if !t.send(stage, line) {
		return reply{}, false
	}
	rp, err := readReply(t.r, t.caps.enhanced, nil)
	if err != nil {
		t.failReply(stage, err)
		return reply{}, false
	}
	return rp, true
}

// quit ends a healthy session politely.
func (t *txn) quit() { t.quietly("QUIT") }

// quietly sends a command whose outcome doesn't matter, because every result is already final.
func (t *txn) quietly(line string) {
	t.arm(t.c.cfg.CommandTimeout)
	if _, err := t.w.WriteString(line + "\r\n"); err != nil || t.w.Flush() != nil {
		return
	}
	_, _ = readReply(t.r, false, nil)
}

// rejected records a non-success reply for every pending recipient, and ends the session.
func (t *txn) rejected(stage Stage, rp reply) {
	r := classify(stage, rp, t.c.cfg.QuotaPermanent)
	t.fail(r, nil)
	if rp.code != 421 {
		t.quit()
	}
}

// envelope checks the size and SMTPUTF8 against the capabilities, then sends MAIL FROM.
func (t *txn) envelope(header []byte) bool {
	declared := t.m.BodySize + int64(len(header))
	sender := t.m.Sender
	switch {
	case t.caps.sizeLimit > 0 && declared > t.caps.sizeLimit:
		t.fail(Result{Outcome: Permanent, Reason: ReasonTooLarge, Stage: StageMail}, nil)
		t.quit()
		return false
	case sender.NeedsSMTPUTF8() && !t.caps.smtpUTF8:
		t.fail(Result{Outcome: Permanent, Reason: ReasonSMTPUTF8, Stage: StageMail}, nil)
		t.quit()
		return false
	}
	utf8 := sender.NeedsSMTPUTF8()
	pending := false
	for i, r := range t.m.Recipients {
		switch {
		case !r.NeedsSMTPUTF8():
			pending = true
		case t.caps.smtpUTF8:
			pending, utf8 = true, true
		default:
			t.d.Recipients[i] = Result{Outcome: Permanent, Reason: ReasonSMTPUTF8, Stage: StageRcpt}
			t.done[i] = true
		}
	}
	if !pending {
		t.quit()
		return false
	}
	line := "MAIL FROM:<" + sender.Wire() + ">"
	if t.caps.eightBitMIME {
		line += " BODY=8BITMIME"
	}
	if utf8 {
		line += " SMTPUTF8"
	}
	if t.caps.size {
		line += " SIZE=" + strconv.FormatInt(declared, 10)
	}
	rp, ok := t.command(StageMail, line)
	if !ok {
		return false
	}
	if rp.code/100 != 2 {
		t.rejected(StageMail, rp)
		return false
	}
	return true
}

// recipients sends RCPT TO for every pending recipient and returns the accepted indices, in order.
func (t *txn) recipients() ([]int, bool) {
	var accepted []int
	for i, r := range t.m.Recipients {
		if t.done[i] {
			continue
		}
		rp, ok := t.command(StageRcpt, "RCPT TO:<"+r.Wire()+">")
		if !ok {
			return nil, false
		}
		switch rp.code / 100 {
		case 2:
			accepted = append(accepted, i)
			continue
		case 3:
			// The server may have counted the recipient as accepted, so the replies after the "." could no
			// longer be matched to recipients. Stop here.
			t.fail(Result{Reason: ReasonProtocol, Stage: StageRcpt, Code: rp.code, Enhanced: rp.enh}, errWrongClass)
			return nil, false
		}
		res := classify(StageRcpt, rp, t.c.cfg.QuotaPermanent)
		t.d.Recipients[i], t.done[i] = res, true
		if rp.code == 421 {
			// The server is closing the connection: every other recipient gets the same answer.
			t.fail(res, nil)
			return nil, false
		}
	}
	return accepted, true
}

// data sends DATA and streams the payload, without the final ".". It returns true only if the body ended
// with a bare io.EOF and fitted the declared size.
func (t *txn) data(header []byte) bool {
	rp, ok := t.command(StageData, "DATA")
	if !ok {
		return false
	}
	if rp.code != 354 {
		t.rejected(StageData, rp)
		return false
	}
	declared := t.m.BodySize + int64(len(header))
	cfg := &t.c.cfg
	// Capped so that the multiplication can't overflow; MaxBodySize keeps declared itself in range.
	t.arm(cfg.DataTimeout + time.Duration(min(declared/cfg.MinDataRate, 1<<30))*time.Second)
	dw := newDataWriter(t.w, declared)
	if header != nil {
		dw.header(header)
	}
	err := copyBody(t.ctx, dw, t.m.Body)
	if err == nil {
		err = dw.finish()
	}
	switch {
	case errors.Is(err, errBody):
		t.fail(Result{Reason: ReasonBody, Stage: StageBody}, err)
		return false
	case err != nil:
		t.failIO(StageBody, err)
		return false
	case dw.over:
		// Nothing past the declared size was sent. Drop the connection (deferred in run) and report the
		// exact size for the next attempt (design §3.5).
		t.d.MeasuredSize = dw.sent - int64(len(header))
		t.fail(Result{Reason: ReasonSizeOverflow, Stage: StageBody}, nil)
		return false
	}
	return true // The last of the payload is still buffered: commit flushes it with the ".".
}

// commit sends the final "." unless ctx has ended (design §3.6 step 1, invariant 5). The cancellation hook
// stays armed for the write of the ".": ctx ending during it, by cancellation or deadline, cuts the write
// short. The check and the write deadline are set under t.mu, so the hook either runs first (abort) or cuts
// the write. Only once the write is done is the hook stopped, and waited for if it already started, so the
// replies are read on their own deadline whatever happens to ctx.
func (t *txn) commit(ctx context.Context, stop func() bool, hookDone <-chan struct{}) bool {
	deadline := time.Now().Add(t.c.cfg.CommandTimeout)
	if cd, ok := ctx.Deadline(); ok && cd.Before(deadline) {
		deadline = cd
	}
	t.mu.Lock()
	if t.cancelled || ctx.Err() != nil {
		t.mu.Unlock()
		t.fail(Result{Reason: ReasonAborted, Stage: StageBody}, context.Cause(ctx))
		return false
	}
	_ = t.raw.SetDeadline(deadline)
	// From the first write of the "." the server may have it, even if the write then fails.
	t.d.Committed = true
	t.mu.Unlock()
	_, err := t.w.WriteString(".\r\n")
	if err == nil {
		err = t.w.Flush()
	}
	if !stop() {
		<-hookDone // It set a deadline in the past; replies sets its own once it has finished.
	}
	if err != nil {
		t.failIO(StageDot, err)
		return false
	}
	return true
}

// replies reads exactly one reply per accepted recipient, in order (RFC 2033 §4.2), within
// PostDotTimeout. A missing reply leaves that recipient and the rest temporary.
func (t *txn) replies(accepted []int) {
	end := time.Now().Add(t.c.cfg.PostDotTimeout)
	_ = t.raw.SetDeadline(end)
	for _, i := range accepted {
		rp, err := readReply(t.r, t.caps.enhanced, nil)
		if err != nil {
			t.failReply(StageDot, err)
			return
		}
		if rp.code/100 == 2 {
			t.d.Recipients[i] = Result{Outcome: Delivered, Stage: StageDot, Code: rp.code, Enhanced: rp.enh}
		} else {
			t.d.Recipients[i] = classify(StageDot, rp, t.c.cfg.QuotaPermanent)
		}
		t.done[i] = true
	}
	if q := time.Now().Add(t.c.cfg.CommandTimeout); q.Before(end) {
		end = q
	}
	_ = t.raw.SetDeadline(end)
	if _, err := t.w.WriteString("QUIT\r\n"); err == nil && t.w.Flush() == nil {
		_, _ = readReply(t.r, false, nil)
	}
}
