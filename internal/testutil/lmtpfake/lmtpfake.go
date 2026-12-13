// SPDX-License-Identifier: MIT

// Package lmtpfake is a scripted, strict LMTP server for tests (design §10). It speaks TLS only (implicit,
// or STARTTLS before anything else), with a per-server CA and ML-KEM groups only, and records what the
// client sent.
//
// It is strict about the DATA payload: a bare CR or LF, a line starting with an unstuffed '.', or more
// bytes than the declared SIZE is a violation, and every violation fails the test at cleanup. Replies are
// scripted per step; the defaults are what Dovecot 2.4.5 sends.
package lmtpfake

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// ServerName is the name in the server certificate.
const ServerName = "lmtp.example.net"

// Drop is a scripted reply that closes the connection instead of replying.
const Drop = "\x00drop"

// DefaultCaps are Dovecot 2.4.5's LMTP capabilities.
var DefaultCaps = []string{"8BITMIME", "CHUNKING", "ENHANCEDSTATUSCODES", "PIPELINING", "SIZE", "SMTPUTF8"}

// Step is a point in the conversation, for delays.
type Step uint8

// Steps.
const (
	StepGreeting Step = iota
	StepLHLO
	StepStartTLS
	StepMail
	StepRcpt
	StepData
	StepDot // each per-recipient reply after the final "."
	StepQuit
	StepPayload // before reading the DATA payload, after the 354
)

// Script says how the server answers. Every reply is the full reply text without the final CRLF; use
// "\r\n" between the lines of a multiline reply. A reply starting with "421" closes the connection after
// it is sent, and Drop closes it without a reply.
type Script struct {
	StartTLS bool     // plaintext greeting, then STARTTLS; implicit TLS otherwise
	Greeting string   // default "220 lmtp.example.net Dovecot ready."
	Caps     []string // nil: DefaultCaps; "STARTTLS" is added before the handshake in StartTLS mode
	// PreTLSCaps, if not nil, replaces Caps before the STARTTLS handshake ("STARTTLS" is still added).
	PreTLSCaps []string
	LHLO       string // replaces the whole LHLO reply
	// StartTLSReply defaults to "220 2.0.0 Begin TLS negotiation now."; Inject is sent right after it,
	// before the handshake.
	StartTLSReply string
	Inject        string
	Mail          string   // default "250 2.1.0 OK"
	Rcpt          []string // by RCPT order; default "250 2.1.5 OK"
	Data          string   // default "354 OK"
	Replies       []string // after the ".", by accepted recipient; default "250 2.0.0 Saved"
	Delay         map[Step]time.Duration
	Hangup        map[Step]bool       // close the connection after replying at the step
	Groups        []tls.CurveID       // server groups; nil: X25519MLKEM768
	TLS           func(c *tls.Config) // edits the server TLS configuration
}

// Session records one connection.
type Session struct {
	Commands     []string // command lines, without CRLF
	Data         []byte   // the DATA payload as received (stuffed), without the final ".\r\n"
	Message      []byte   // the payload with dot-stuffing removed
	Declared     int64    // the MAIL FROM SIZE= value, -1 if none
	Committed    bool     // the final "." arrived
	Group        tls.CurveID
	HelloVersion []uint16 // the ClientHello's supported versions
	HelloGroups  []tls.CurveID
	HandshakeErr error
	Violations   []string
}

// Server is a fake LMTP server.
type Server struct {
	t      testing.TB
	script Script
	pool   *x509.CertPool
	cert   tls.Certificate

	wg       sync.WaitGroup
	mu       sync.Mutex
	sessions []*Session
	conns    []net.Conn
}

// New returns a server that fails t at cleanup on any violation.
func New(tb testing.TB, s Script) *Server {
	tb.Helper()
	srv := &Server{t: tb, script: s}
	srv.pool, srv.cert = newCA(tb)
	tb.Cleanup(func() {
		srv.Wait()
		for i, sess := range srv.Sessions() {
			for _, v := range sess.Violations {
				tb.Errorf("lmtpfake: session %d: %s", i, v)
			}
		}
	})
	return srv
}

// RootCAs returns a pool holding the server's CA.
func (s *Server) RootCAs() *x509.CertPool { return s.pool }

// Dial serves a new session over net.Pipe and returns the client end. Its signature matches lmtp.Config.Dial.
func (s *Server) Dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	// The session outlives the dial context, which the client cancels once connected.
	ctx = context.WithoutCancel(ctx)
	s.wg.Go(func() { s.serve(ctx, server) })
	return client, nil
}

// Listen serves sessions on a loopback TCP port until cleanup, and returns its address.
func (s *Server) Listen() string {
	s.t.Helper()
	ctx := context.WithoutCancel(s.t.Context())
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		s.t.Fatal(err)
	}
	done := make(chan struct{})
	s.t.Cleanup(func() {
		_ = l.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.wg.Go(func() { s.serve(ctx, c) })
		}
	}()
	return l.Addr().String()
}

// HangupAll closes every connection, as a network failure would.
func (s *Server) HangupAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		_ = c.Close()
	}
}

// Wait waits for every session started so far to end.
func (s *Server) Wait() { s.wg.Wait() }

// Sessions returns the sessions so far. Call Wait first.
func (s *Server) Sessions() []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.sessions)
}

func (s *Server) tlsConfig(sess *Session) *tls.Config {
	groups := s.script.Groups
	if groups == nil {
		groups = []tls.CurveID{tls.X25519MLKEM768}
	}
	c := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: groups,
		Certificates:     []tls.Certificate{s.cert},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sess.HelloVersion = slices.Clone(h.SupportedVersions)
			sess.HelloGroups = slices.Clone(h.SupportedCurves)
			return nil, nil
		},
	}
	if s.script.TLS != nil {
		s.script.TLS(c)
	}
	return c
}

// conn is one session's connection state.
type conn struct {
	ctx  context.Context // for the session's handshakes
	s    *Server
	sess *Session
	c    net.Conn
	r    *bufio.Reader
}

func (s *Server) serve(ctx context.Context, raw net.Conn) {
	sess := &Session{Declared: -1}
	s.mu.Lock()
	s.sessions = append(s.sessions, sess)
	s.conns = append(s.conns, raw)
	s.mu.Unlock()
	c := &conn{ctx: ctx, s: s, sess: sess, c: raw}
	defer func() { _ = raw.Close() }() // Not the TLS layer: see the lmtp client.
	if !s.script.StartTLS && !c.handshake() {
		return
	}
	c.r = bufio.NewReader(c.c)
	if c.reply(StepGreeting, s.script.Greeting, "220 "+ServerName+" Dovecot ready.") {
		c.loop()
	}
}

func (c *conn) handshake() bool {
	tc := tls.Server(c.c, c.s.tlsConfig(c.sess))
	if err := tc.HandshakeContext(c.ctx); err != nil {
		c.sess.HandshakeErr = err
		return false
	}
	c.sess.Group = tc.ConnectionState().CurveID
	c.c = tc
	return true
}

func (c *conn) violation(msg string) { c.sess.Violations = append(c.sess.Violations, msg) }

// reply sends text, or def if text is empty, after the step's delay. It returns false once the connection
// is closed.
func (c *conn) reply(step Step, text, def string) bool {
	if d := c.s.script.Delay[step]; d > 0 {
		time.Sleep(d)
	}
	if text == "" {
		text = def
	}
	if text == Drop {
		return false
	}
	if _, err := c.c.Write([]byte(text + "\r\n")); err != nil {
		return false
	}
	return !strings.HasPrefix(text, "421") && !c.s.script.Hangup[step]
}

// state is the conversation state of one session.
type state struct {
	tlsDone, hello, mail, utf8 bool
	rcpts, accepted            int
	caps                       map[string]bool // keywords advertised by the last LHLO reply
}

// loop serves commands until QUIT or the connection ends.
func (c *conn) loop() {
	st := &state{tlsDone: !c.s.script.StartTLS}
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return
		}
		cmd, ok := strings.CutSuffix(line, "\r\n")
		if !ok || strings.ContainsRune(cmd, '\r') {
			c.violation("command line not ended by CRLF")
		}
		c.sess.Commands = append(c.sess.Commands, cmd)
		verb, _, _ := strings.Cut(cmd, " ")
		verb = strings.ToUpper(verb)
		if !st.tlsDone && verb != "LHLO" && verb != "STARTTLS" && verb != "QUIT" {
			c.violation(verb + " before STARTTLS")
		}
		if !c.command(st, verb, cmd) {
			return
		}
	}
}

// command answers one command. It returns false once the session is over.
func (c *conn) command(st *state, verb, cmd string) bool {
	sc := &c.s.script
	switch verb {
	case "LHLO":
		st.hello, st.mail, st.rcpts, st.accepted = true, false, 0, 0
		text := sc.LHLO
		if text == "" {
			text = c.lhlo(st.tlsDone)
		}
		st.caps = advertised(text)
		return c.reply(StepLHLO, text, "")
	case "STARTTLS":
		if st.tlsDone {
			c.violation("STARTTLS twice")
		}
		st.tlsDone, st.hello = true, false
		return c.startTLS()
	case "MAIL":
		if !st.hello {
			c.violation("MAIL before LHLO")
		}
		c.sess.Declared = declaredSize(cmd)
		c.checkMail(st, cmd)
		st.mail = isOK(sc.Mail)
		return c.reply(StepMail, sc.Mail, "250 2.1.0 OK")
	case "RCPT":
		return c.rcpt(st, cmd)
	case "DATA":
		if st.accepted == 0 {
			c.violation("DATA without an accepted recipient")
		}
		accepted := st.accepted
		st.mail, st.rcpts, st.accepted = false, 0, 0
		return c.data(accepted)
	case "RSET":
		st.mail, st.rcpts, st.accepted = false, 0, 0
		return c.reply(StepRcpt, "", "250 2.0.0 OK")
	case "QUIT":
		c.reply(StepQuit, "", "221 2.0.0 Bye")
		return false
	}
	c.violation("unknown command " + strconv.Quote(verb))
	return c.reply(StepMail, "", "500 5.5.1 Unknown command")
}

func (c *conn) rcpt(st *state, cmd string) bool {
	if !st.mail {
		c.violation("RCPT without MAIL")
	}
	if !st.utf8 && strings.ContainsFunc(cmd, func(r rune) bool { return r >= utf8.RuneSelf }) {
		c.violation("UTF-8 RCPT without SMTPUTF8 on MAIL (RFC 6531 §3.4)")
	}
	text := at(c.s.script.Rcpt, st.rcpts)
	st.rcpts++
	if isOK(text) {
		st.accepted++
	}
	return c.reply(StepRcpt, text, "250 2.1.5 OK")
}

// checkMail checks MAIL FROM parameters against the advertised capabilities (RFC 1870, 6152, 6531; SIZE is
// mandatory when advertised, design §3.5).
func (c *conn) checkMail(st *state, cmd string) {
	params := map[string]bool{}
	for _, f := range mailParams(cmd) {
		key, _, _ := strings.Cut(strings.ToUpper(f), "=")
		params[key] = true
	}
	switch {
	case params["SIZE"] && !st.caps["SIZE"]:
		c.violation("SIZE= without the SIZE capability")
	case !params["SIZE"] && st.caps["SIZE"]:
		c.violation("no SIZE= although SIZE is advertised")
	}
	if params["BODY"] && !st.caps["8BITMIME"] {
		c.violation("BODY= without the 8BITMIME capability")
	}
	if params["SMTPUTF8"] && !st.caps["SMTPUTF8"] {
		c.violation("SMTPUTF8 without the capability")
	}
	st.utf8 = params["SMTPUTF8"]
}

// advertised returns the capability keywords in an LHLO reply.
func advertised(reply string) map[string]bool {
	caps := map[string]bool{}
	lines := strings.Split(reply, "\r\n")
	for _, l := range lines[1:] {
		if len(l) > 4 {
			keyword, _, _ := strings.Cut(l[4:], " ")
			caps[strings.ToUpper(keyword)] = true
		}
	}
	return caps
}

func (c *conn) lhlo(tlsDone bool) string {
	caps := c.s.script.Caps
	if caps == nil {
		caps = DefaultCaps
	}
	if !tlsDone {
		if c.s.script.PreTLSCaps != nil {
			caps = c.s.script.PreTLSCaps
		}
		caps = append(slices.Clone(caps), "STARTTLS")
	}
	lines := append([]string{ServerName}, caps...)
	var b strings.Builder
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		if i > 0 {
			b.WriteString("\r\n")
		}
		b.WriteString("250" + sep + l)
	}
	return b.String()
}

func (c *conn) startTLS() bool {
	sc := &c.s.script
	text := sc.StartTLSReply
	if text == "" {
		text = "220 2.0.0 Begin TLS negotiation now."
	}
	if !strings.HasPrefix(text, "220") || sc.Inject == "" {
		if !c.reply(StepStartTLS, text, "") {
			return false
		}
		if !strings.HasPrefix(text, "220") {
			return true
		}
	} else if !c.reply(StepStartTLS, text+"\r\n"+strings.TrimSuffix(sc.Inject, "\r\n"), "") {
		// Inject goes in the same write as the reply, so that the client reads both at once.
		return false
	}
	if c.r.Buffered() > 0 {
		c.violation("client sent data before the TLS handshake")
	}
	if !c.handshake() {
		return false
	}
	c.r = bufio.NewReader(c.c)
	return true
}

// data answers DATA, reads the payload and sends one reply per accepted recipient.
func (c *conn) data(accepted int) bool {
	sc := &c.s.script
	if !c.reply(StepData, sc.Data, "354 OK") {
		return false
	}
	if sc.Data != "" && !strings.HasPrefix(sc.Data, "354") {
		return true
	}
	if d := sc.Delay[StepPayload]; d > 0 {
		time.Sleep(d)
	}
	if !c.readPayload() {
		return false
	}
	for i := range accepted {
		if !c.reply(StepDot, at(sc.Replies, i), "250 2.0.0 Saved") {
			return false
		}
	}
	return true
}

// readPayload reads DATA lines up to the final ".", checking each. It returns false if the connection ended
// first.
func (c *conn) readPayload() bool {
	sess := c.sess
	over := false
	for {
		line, err := c.r.ReadBytes('\n')
		if bytes.Equal(line, []byte(".\r\n")) {
			sess.Committed = true
			return true
		}
		sess.Data = append(sess.Data, line...)
		body := line
		if len(line) > 0 && line[0] == '.' {
			if len(line) < 2 || line[1] != '.' {
				c.violation("line starts with an unstuffed '.'")
			}
			body = line[1:]
		}
		sess.Message = append(sess.Message, body...)
		if !over && sess.Declared >= 0 && int64(len(sess.Message)) > sess.Declared {
			over = true
			c.violation("received more than the declared SIZE")
		}
		if err != nil {
			return false // A partial line at the end of a dropped connection isn't a violation.
		}
		content, ok := bytes.CutSuffix(line, []byte("\r\n"))
		if !ok || bytes.ContainsAny(content, "\r\n") {
			c.violation("bare CR or LF in DATA")
		}
	}
}

// mailParams returns the parameters after the path. A quoted local part may contain spaces, so they are
// taken from after the closing '>'.
func mailParams(cmd string) []string {
	return strings.Fields(cmd[strings.LastIndexByte(cmd, '>')+1:])
}

func declaredSize(cmd string) int64 {
	for _, f := range mailParams(cmd) {
		if v, ok := strings.CutPrefix(strings.ToUpper(f), "SIZE="); ok {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				return n
			}
		}
	}
	return -1
}

func isOK(text string) bool { return text == "" || text[0] == '2' }

func at(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return ""
}

var errCert = errors.New("lmtpfake: certificate generation failed")

// newCA returns a pool holding a new CA, and a server certificate for ServerName signed by it. Validity
// starts in 1999 so that testing/synctest's fake clock (which starts in 2000) is inside it.
func newCA(tb testing.TB) (*x509.CertPool, tls.Certificate) {
	tb.Helper()
	caKey, err1 := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, err2 := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := errors.Join(err1, err2); err != nil {
		tb.Fatal(err)
	}
	from, until := time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lmtpfake CA"},
		NotBefore:             from,
		NotAfter:              until,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		tb.Fatal(errors.Join(errCert, err))
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		tb.Fatal(errors.Join(errCert, err))
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: ServerName},
		DNSNames:     []string{ServerName},
		NotBefore:    from,
		NotAfter:     until,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		tb.Fatal(errors.Join(errCert, err))
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
