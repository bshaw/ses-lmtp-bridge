// SPDX-License-Identifier: MIT

package lmtp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
	"github.com/bshaw/ses-lmtp-bridge/internal/pqtls"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/lmtpfake"
)

const body = "Subject: test\r\n\r\nhello\r\n"

func testConfig(srv *lmtpfake.Server) Config {
	return Config{
		Addr:           lmtpfake.ServerName + ":24",
		RootCAs:        srv.RootCAs(),
		HeloName:       "bridge.example.net",
		ConnectTimeout: 5 * time.Second,
		CommandTimeout: 5 * time.Second,
		DataTimeout:    5 * time.Second,
		MinDataRate:    1 << 20,
		PostDotTimeout: 20 * time.Second,
		Dial:           srv.Dial,
	}
}

func newClient(t *testing.T, srv *lmtpfake.Server, edit func(*Config)) *Client {
	t.Helper()
	cfg := testConfig(srv)
	if edit != nil {
		edit(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustParse(t *testing.T, s string) address.Address {
	t.Helper()
	a, err := address.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func message(t *testing.T, payload string, rcpts ...string) Message {
	t.Helper()
	sender, err := address.ParseReversePath("sender@example.net")
	if err != nil {
		t.Fatal(err)
	}
	m := Message{Sender: sender, Body: strings.NewReader(payload), BodySize: int64(len(payload))}
	for _, r := range rcpts {
		m.Recipients = append(m.Recipients, mustParse(t, r))
	}
	return m
}

// deliver runs one delivery against a new fake server and waits for the server to finish.
func deliver(t *testing.T, s lmtpfake.Script, edit func(*Config), m Message) (Delivery, *lmtpfake.Session) {
	t.Helper()
	srv := lmtpfake.New(t, s)
	c := newClient(t, srv, func(c *Config) {
		if edit != nil {
			edit(c)
		}
		if c.Addr == "" {
			c.Addr = srv.Listen()
		}
	})
	d := c.Deliver(t.Context(), m)
	srv.Wait()
	sessions := srv.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
	return d, sessions[0]
}

func ok() Result {
	return Result{Outcome: Delivered, Stage: StageDot, Code: 250, Enhanced: Enhanced{2, 0, 0}}
}

func checkResults(t *testing.T, d Delivery, want ...Result) {
	t.Helper()
	if !slices.Equal(d.Recipients, want) {
		t.Errorf("results:\n got %+v\nwant %+v", d.Recipients, want)
	}
}

func TestDeliverBaseline(t *testing.T) {
	t.Parallel()
	d, sess := deliver(t, lmtpfake.Script{
		Rcpt: []string{"", "550 5.1.1 <nobody@example.com> User doesn't exist: nobody@example.com"},
	}, nil, message(t, body, "alice@example.com", "nobody@example.com", "alice+tag@example.com"))
	checkResults(t, d, ok(),
		Result{Outcome: Permanent, Reason: ReasonRcptRejected, Stage: StageRcpt, Code: 550, Enhanced: Enhanced{5, 1, 1}},
		ok())
	if d.Err != nil || !d.Committed || d.Group != tls.X25519MLKEM768 || d.MeasuredSize != 0 {
		t.Errorf("delivery = %+v", d)
	}
	want := []string{
		"LHLO bridge.example.net",
		fmt.Sprintf("MAIL FROM:<sender@example.net> BODY=8BITMIME SIZE=%d", len(body)),
		"RCPT TO:<alice@example.com>",
		"RCPT TO:<nobody@example.com>",
		"RCPT TO:<alice+tag@example.com>",
		"DATA",
		"QUIT",
	}
	if !slices.Equal(sess.Commands, want) {
		t.Errorf("commands:\n got %q\nwant %q", sess.Commands, want)
	}
	if string(sess.Message) != body || !sess.Committed {
		t.Errorf("message = %q, committed %v", sess.Message, sess.Committed)
	}
}

func temp(reason Reason, stage Stage, code int, enh Enhanced) Result {
	return Result{Outcome: Temporary, Reason: reason, Stage: stage, Code: code, Enhanced: enh}
}

func perm(reason Reason, stage Stage, code int, enh Enhanced) Result {
	return Result{Outcome: Permanent, Reason: reason, Stage: stage, Code: code, Enhanced: enh}
}

// TestDeliverScenarios covers the conversation paths: per-recipient replies, 421 at every stage, rejected
// commands and malformed replies (design §3.5, §9 cases 5, 6, 11, 12, 14, 30, 31).
func TestDeliverScenarios(t *testing.T) {
	t.Parallel()
	two := []string{"a@example.com", "b@example.com"}
	none := Enhanced{}
	tests := []struct {
		name      string
		script    lmtpfake.Script
		edit      func(*Config)
		rcpts     []string
		want      []Result
		committed bool
		err       bool // d.Err set
		commands  []string
	}{
		{
			name:   "case 5: 4xx for one recipient after the dot",
			script: lmtpfake.Script{Replies: []string{"", "451 4.3.0 Temporary failure"}},
			rcpts:  two, committed: true,
			want: []Result{ok(), temp(ReasonTempReply, StageDot, 451, Enhanced{4, 3, 0})},
		},
		{
			name:   "case 6: 5xx for one recipient after the dot",
			script: lmtpfake.Script{Replies: []string{"554 5.6.0 Rejected", ""}},
			rcpts:  two, committed: true,
			want: []Result{perm(ReasonRejected, StageDot, 554, Enhanced{5, 6, 0}), ok()},
		},
		{
			name:   "quota 552 5.2.2 is temporary by default",
			script: lmtpfake.Script{Replies: []string{"552 5.2.2 <a@example.com> Quota exceeded", ""}},
			rcpts:  two, committed: true,
			want: []Result{temp(ReasonQuota, StageDot, 552, Enhanced{5, 2, 2}), ok()},
		},
		{
			name:   "quota 552 5.2.2 with QuotaPermanent",
			script: lmtpfake.Script{Replies: []string{"552 5.2.2 Quota exceeded"}},
			edit:   func(c *Config) { c.QuotaPermanent = true },
			rcpts:  two[:1], committed: true,
			want: []Result{perm(ReasonQuota, StageDot, 552, Enhanced{5, 2, 2})},
		},
		{
			name:   "quota 452 4.2.2 stays temporary with QuotaPermanent",
			script: lmtpfake.Script{Replies: []string{"452 4.2.2 Quota exceeded"}},
			edit:   func(c *Config) { c.QuotaPermanent = true },
			rcpts:  two[:1], committed: true,
			want: []Result{temp(ReasonQuota, StageDot, 452, Enhanced{4, 2, 2})},
		},
		{
			name:   "too large after the dot",
			script: lmtpfake.Script{Replies: []string{"552 5.2.3 Message too large"}},
			rcpts:  two[:1], committed: true,
			want: []Result{perm(ReasonTooLarge, StageDot, 552, Enhanced{5, 2, 3})},
		},
		{
			name:   "case 31: connection dropped after one of two replies",
			script: lmtpfake.Script{Replies: []string{"", lmtpfake.Drop}},
			rcpts:  two, committed: true, err: true,
			want: []Result{ok(), temp(ReasonConnection, StageDot, 0, none)},
		},
		{
			// After a malformed reply the framing is lost: later replies must not be trusted.
			name:   "malformed reply after the dot ends the replies",
			script: lmtpfake.Script{Replies: []string{"hello", ""}},
			rcpts:  two, committed: true, err: true,
			want: []Result{temp(ReasonProtocol, StageDot, 0, none), temp(ReasonProtocol, StageDot, 0, none)},
		},
		{
			name:   "any 2xx after the dot is delivered",
			script: lmtpfake.Script{Replies: []string{"251 2.1.5 OK"}},
			rcpts:  two[:1], committed: true,
			want: []Result{{Outcome: Delivered, Stage: StageDot, Code: 251, Enhanced: Enhanced{2, 1, 5}}},
		},
		{
			name:   "421 after the dot",
			script: lmtpfake.Script{Replies: []string{"421 4.3.2 Shutting down"}},
			rcpts:  two, committed: true, err: true,
			want: []Result{
				temp(ReasonTempReply, StageDot, 421, Enhanced{4, 3, 2}),
				temp(ReasonConnection, StageDot, 0, none),
			},
		},
		{
			name:   "no recipient accepted: RSET, no DATA",
			script: lmtpfake.Script{Rcpt: []string{"550 5.1.1 No such user", "450 4.2.1 Busy"}},
			rcpts:  two,
			want: []Result{
				perm(ReasonRcptRejected, StageRcpt, 550, Enhanced{5, 1, 1}),
				temp(ReasonTempReply, StageRcpt, 450, Enhanced{4, 2, 1}),
			},
			commands: []string{
				"LHLO bridge.example.net", "MAIL FROM:<sender@example.net> BODY=8BITMIME SIZE=24",
				"RCPT TO:<a@example.com>", "RCPT TO:<b@example.com>", "RSET", "QUIT",
			},
		},
		{
			name:   "421 to the first RCPT",
			script: lmtpfake.Script{Rcpt: []string{"421 4.3.2 Shutting down"}},
			rcpts:  two, err: true,
			want: []Result{
				temp(ReasonTempReply, StageRcpt, 421, Enhanced{4, 3, 2}),
				temp(ReasonTempReply, StageRcpt, 421, Enhanced{4, 3, 2}),
			},
		},
		{
			name:   "421 to MAIL",
			script: lmtpfake.Script{Mail: "421 4.3.2 Shutting down"},
			rcpts:  two, err: true,
			want: []Result{
				temp(ReasonTempReply, StageMail, 421, Enhanced{4, 3, 2}),
				temp(ReasonTempReply, StageMail, 421, Enhanced{4, 3, 2}),
			},
		},
		{
			name:   "5xx to MAIL is permanent",
			script: lmtpfake.Script{Mail: "550 5.7.1 Sender rejected"},
			rcpts:  two[:1], err: true,
			want: []Result{perm(ReasonRejected, StageMail, 550, Enhanced{5, 7, 1})},
			commands: []string{
				"LHLO bridge.example.net", "MAIL FROM:<sender@example.net> BODY=8BITMIME SIZE=24",
				"QUIT",
			},
		},
		{
			name:   "SIZE over the limit at MAIL (Dovecot limits profile)",
			script: lmtpfake.Script{Mail: "552 5.2.3 Message size exceeds administrative limit"},
			rcpts:  two[:1], err: true,
			want: []Result{perm(ReasonTooLarge, StageMail, 552, Enhanced{5, 2, 3})},
		},
		{
			name: "basic 552 to MAIL without enhanced codes",
			script: lmtpfake.Script{
				Caps: []string{"SIZE"}, Mail: "552 Too big",
			},
			rcpts: two[:1], err: true,
			want: []Result{perm(ReasonTooLarge, StageMail, 552, none)},
		},
		{
			name: "basic codes without ENHANCEDSTATUSCODES ignore enhanced-looking text",
			script: lmtpfake.Script{
				Caps: []string{}, Rcpt: []string{"550 5.2.2 No such user"}, Replies: []string{"552 5.1.1 Full"},
			},
			rcpts: two, committed: true,
			want: []Result{
				perm(ReasonRcptRejected, StageRcpt, 550, none),
				temp(ReasonQuota, StageDot, 552, none),
			},
			commands: []string{
				"LHLO bridge.example.net", "MAIL FROM:<sender@example.net>",
				"RCPT TO:<a@example.com>", "RCPT TO:<b@example.com>", "DATA", "QUIT",
			},
		},
		{
			name:   "4xx to MAIL",
			script: lmtpfake.Script{Mail: "451 4.3.0 Try later"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonTempReply, StageMail, 451, Enhanced{4, 3, 0})},
		},
		{
			name:   "5xx to DATA",
			script: lmtpfake.Script{Data: "554 5.5.1 No valid recipients"},
			rcpts:  two, err: true,
			want: []Result{
				perm(ReasonRejected, StageData, 554, Enhanced{5, 5, 1}),
				perm(ReasonRejected, StageData, 554, Enhanced{5, 5, 1}),
			},
		},
		{
			name:   "unexpected 250 to DATA",
			script: lmtpfake.Script{Data: "250 2.0.0 OK"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonProtocol, StageData, 250, Enhanced{2, 0, 0})},
		},
		{
			name:   "3xx other than 354 to DATA",
			script: lmtpfake.Script{Data: "334 x"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonProtocol, StageData, 334, none)},
		},
		{
			name:   "421 to DATA",
			script: lmtpfake.Script{Data: "421 4.3.2 Bye"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonTempReply, StageData, 421, Enhanced{4, 3, 2})},
		},
		{
			name:   "case 30: greeting not 220",
			script: lmtpfake.Script{Greeting: "554 5.3.2 Go away"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonSession, StageGreeting, 554, none)},
		},
		{
			name:   "case 30: greeting 2xx but not 220",
			script: lmtpfake.Script{Greeting: "250 lmtp.example.net"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonSession, StageGreeting, 250, none)},
		},
		{
			name:   "greeting dropped",
			script: lmtpfake.Script{Greeting: lmtpfake.Drop},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonConnection, StageGreeting, 0, none)},
		},
		{
			name:   "case 30: LHLO rejected",
			script: lmtpfake.Script{LHLO: "500 5.5.1 No"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonSession, StageLHLO, 500, none)},
		},
		{
			name:   "malformed greeting",
			script: lmtpfake.Script{Greeting: "hello"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonProtocol, StageGreeting, 0, none)},
		},
		{
			name:   "multiline LHLO with mixed codes",
			script: lmtpfake.Script{LHLO: "250-x\r\n251 SIZE"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonProtocol, StageLHLO, 0, none)},
		},
		{
			name:   "too many LHLO lines",
			script: lmtpfake.Script{LHLO: strings.Repeat("250-X\r\n", maxReplyLines) + "250 X"},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonProtocol, StageLHLO, 0, none)},
		},
		{
			name:   "reply line too long",
			script: lmtpfake.Script{Mail: "250 " + strings.Repeat("x", maxReplyLine)},
			rcpts:  two[:1], err: true,
			want: []Result{temp(ReasonProtocol, StageMail, 0, none)},
		},
		{
			name:   "unexpected 3xx to RCPT stops the transaction",
			script: lmtpfake.Script{Rcpt: []string{"354 What"}},
			rcpts:  two, err: true,
			want: []Result{temp(ReasonProtocol, StageRcpt, 354, none), temp(ReasonProtocol, StageRcpt, 354, none)},
		},
		{
			name:   "case 11: UTF-8 recipient, server without SMTPUTF8",
			script: lmtpfake.Script{Caps: []string{"8BITMIME", "ENHANCEDSTATUSCODES", "SIZE"}},
			rcpts:  []string{"b\u00fcro@example.com", "a@example.com"}, committed: true,
			want: []Result{perm(ReasonSMTPUTF8, StageRcpt, 0, none), ok()},
		},
		{
			name:     "only UTF-8 recipients, server without SMTPUTF8",
			script:   lmtpfake.Script{Caps: []string{"ENHANCEDSTATUSCODES"}},
			rcpts:    []string{"b\u00fcro@example.com"},
			want:     []Result{perm(ReasonSMTPUTF8, StageRcpt, 0, none)},
			commands: []string{"LHLO bridge.example.net", "QUIT"},
		},
		{
			name:  "UTF-8 recipient with SMTPUTF8",
			rcpts: []string{"b\u00fcro@example.com"}, committed: true,
			want: []Result{ok()},
			commands: []string{
				"LHLO bridge.example.net", "MAIL FROM:<sender@example.net> BODY=8BITMIME SMTPUTF8 SIZE=24",
				"RCPT TO:<b\u00fcro@example.com>", "DATA", "QUIT",
			},
		},
		{
			name:   "case 14: over the advertised SIZE",
			script: lmtpfake.Script{Caps: []string{"ENHANCEDSTATUSCODES", "SIZE 23"}},
			rcpts:  two, err: true,
			want: []Result{
				perm(ReasonTooLarge, StageMail, 0, none),
				perm(ReasonTooLarge, StageMail, 0, none),
			},
			commands: []string{"LHLO bridge.example.net", "QUIT"},
		},
		{
			name:   "exactly the advertised SIZE",
			script: lmtpfake.Script{Caps: []string{"ENHANCEDSTATUSCODES", "SIZE 24"}},
			rcpts:  two[:1], committed: true,
			want: []Result{ok()},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, sess := deliver(t, tc.script, tc.edit, message(t, body, tc.rcpts...))
			checkResults(t, d, tc.want...)
			if d.Committed != tc.committed || sess.Committed != tc.committed {
				t.Errorf("committed: client %v, server %v, want %v", d.Committed, sess.Committed, tc.committed)
			}
			if (d.Err != nil) != tc.err {
				t.Errorf("err = %v, want set: %v", d.Err, tc.err)
			}
			if tc.commands != nil && !slices.Equal(sess.Commands, tc.commands) {
				t.Errorf("commands:\n got %q\nwant %q", sess.Commands, tc.commands)
			}
		})
	}
}

// TestNeverSendsPastDeclaredSize covers the SIZE rule (design §3.5): a body larger than declared is cut off
// before the first byte past the declared size, never committed, and measured exactly; the next attempt
// with the measured size goes through. lmtpfake fails the test if it receives more than SIZE.
func TestNeverSendsPastDeclaredSize(t *testing.T) {
	t.Parallel()
	payload := "Subject: lf only\n\nline\n.dot\nend" // 31 bytes; 37 after CRLF conversion and the final CRLF
	const wire = 37
	for _, trace := range []string{"", "0abc9"} {
		hdr := 0
		if trace != "" {
			hdr = len("X-SES-Bridge-Id: 0abc9\r\n")
		}
		for _, declared := range []int64{0, 1, 31, wire - 1} {
			m := message(t, payload, "a@example.com")
			m.BodySize, m.TraceID = declared, trace
			d, sess := deliver(t, lmtpfake.Script{}, nil, m)
			checkResults(t, d, temp(ReasonSizeOverflow, StageBody, 0, Enhanced{}))
			if d.Committed || sess.Committed || d.MeasuredSize != wire {
				t.Errorf("declared %d: committed %v/%v, measured %d, want %d", declared, d.Committed,
					sess.Committed, d.MeasuredSize, wire)
			}
			if int64(len(sess.Message)) > declared+int64(hdr) {
				t.Errorf("declared %d: server received %d bytes", declared, len(sess.Message))
			}
		}
		m := message(t, payload, "a@example.com")
		m.BodySize, m.TraceID = wire, trace
		d, sess := deliver(t, lmtpfake.Script{}, nil, m)
		checkResults(t, d, ok())
		want := "Subject: lf only\r\n\r\nline\r\n.dot\r\nend\r\n"
		if trace != "" {
			want = "X-SES-Bridge-Id: 0abc9\r\n" + want
		}
		if string(sess.Message) != want || sess.Declared != int64(wire+hdr) {
			t.Errorf("trace %q: message %q, declared %d", trace, sess.Message, sess.Declared)
		}
		if !strings.Contains(string(sess.Data), "\r\n..dot\r\n") {
			t.Errorf("trace %q: no dot-stuffing on the wire: %q", trace, sess.Data)
		}
	}
}

// failingReader returns its data, then err.
type failingReader struct {
	data string
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.data == "" {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// TestBodyErrorNeverCommits covers §9 case 37 and the commit point (design §3.6 step 1): only a bare io.EOF
// ends the body.
func TestBodyErrorNeverCommits(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		errors.New("connection reset"),
		fmt.Errorf("checksum: %w", io.EOF),
		io.ErrUnexpectedEOF,
	} {
		m := message(t, body, "a@example.com", "b@example.com")
		m.Body = &failingReader{data: body[:10], err: err}
		d, sess := deliver(t, lmtpfake.Script{}, nil, m)
		r := temp(ReasonBody, StageBody, 0, Enhanced{})
		checkResults(t, d, r, r)
		if d.Committed || sess.Committed || !errors.Is(d.Err, err) {
			t.Errorf("%v: committed %v/%v, err %v", err, d.Committed, sess.Committed, d.Err)
		}
		// The reader's own text stays out of the message (it belongs to the caller).
		if msg := d.Err.Error(); msg != "lmtp: body: body_read: lmtp: reading the message body" {
			t.Errorf("%v: message %q", err, msg)
		}
	}
}

// cancelReader cancels a context when the body has been read, then returns io.EOF.
type cancelReader struct {
	r      io.Reader
	cancel context.CancelFunc
}

func (c *cancelReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if errors.Is(err, io.EOF) {
		c.cancel()
	}
	return n, err //nolint:wrapcheck // A test reader passes the underlying reader's errors through.
}

// TestShutdownNeverSendsDotAfterDeadline is invariant 5: once the context has ended, the final "." is
// never sent, even when the body ended cleanly.
func TestShutdownNeverSendsDotAfterDeadline(t *testing.T) {
	t.Parallel()
	t.Run("cancelled at the end of the body", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		m := message(t, body, "a@example.com")
		m.Body = &cancelReader{r: strings.NewReader(body), cancel: cancel}
		srv := lmtpfake.New(t, lmtpfake.Script{})
		d := newClient(t, srv, nil).Deliver(ctx, m)
		srv.Wait()
		checkResults(t, d, temp(ReasonAborted, StageBody, 0, Enhanced{}))
		if d.Committed || srv.Sessions()[0].Committed || !errors.Is(d.Err, context.Canceled) {
			t.Errorf("committed %v/%v, err %v", d.Committed, srv.Sessions()[0].Committed, d.Err)
		}
	})
	t.Run("deadline passes while streaming", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			m := message(t, body, "a@example.com")
			m.Body = &slowReader{r: strings.NewReader(body), delay: 11 * time.Second}
			srv := lmtpfake.New(t, lmtpfake.Script{})
			d := newClient(t, srv, func(c *Config) { c.DataTimeout = time.Minute }).Deliver(ctx, m)
			srv.Wait()
			checkResults(t, d, temp(ReasonAborted, StageBody, 0, Enhanced{}))
			if d.Committed || srv.Sessions()[0].Committed {
				t.Errorf("committed %v/%v", d.Committed, srv.Sessions()[0].Committed)
			}
		})
	})
	t.Run("cancelled before the start", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		srv := lmtpfake.New(t, lmtpfake.Script{})
		d := newClient(t, srv, nil).Deliver(ctx, message(t, body, "a@example.com"))
		srv.Wait()
		if d.Committed || d.Recipients[0].Reason != ReasonAborted {
			t.Errorf("delivery %+v", d)
		}
	})
	for _, step := range []lmtpfake.Step{
		lmtpfake.StepGreeting, lmtpfake.StepLHLO, lmtpfake.StepMail,
		lmtpfake.StepRcpt, lmtpfake.StepData,
	} {
		t.Run(fmt.Sprintf("cancelled while waiting at step %d", step), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				srv := lmtpfake.New(t, lmtpfake.Script{Delay: map[lmtpfake.Step]time.Duration{step: 2 * time.Second}})
				d := newClient(t, srv, nil).Deliver(ctx, message(t, body, "a@example.com"))
				srv.Wait()
				if d.Committed || d.Recipients[0].Reason != ReasonAborted {
					t.Errorf("delivery %+v", d)
				}
			})
		})
	}
}

// slowReader waits before returning each read.
type slowReader struct {
	r     io.Reader
	delay time.Duration
}

func (s *slowReader) Read(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.r.Read(p) //nolint:wrapcheck // A test reader passes the underlying reader's errors through.
}

// TestRepliesReadAfterDot is design §3.6 step 2: after the ".", the replies are read even when the context
// ends, within PostDotTimeout.
func TestRepliesReadAfterDot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		srv := lmtpfake.New(t, lmtpfake.Script{Delay: map[lmtpfake.Step]time.Duration{lmtpfake.StepDot: 5 * time.Second}})
		time.AfterFunc(time.Second, cancel)
		d := newClient(t, srv, nil).Deliver(ctx, message(t, body, "a@example.com", "b@example.com"))
		srv.Wait()
		checkResults(t, d, ok(), ok())
		if !d.Committed || d.Err != nil {
			t.Errorf("delivery %+v", d)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		srv := lmtpfake.New(t, lmtpfake.Script{Delay: map[lmtpfake.Step]time.Duration{lmtpfake.StepDot: 15 * time.Second}})
		d := newClient(t, srv, nil).Deliver(t.Context(), message(t, body, "a@example.com", "b@example.com"))
		srv.Wait()
		checkResults(t, d, ok(), temp(ReasonConnection, StageDot, 0, Enhanced{}))
		if !d.Committed || d.Err == nil {
			t.Errorf("delivery %+v", d)
		}
	})
}

func TestCommandTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := lmtpfake.New(t, lmtpfake.Script{Delay: map[lmtpfake.Step]time.Duration{lmtpfake.StepRcpt: 6 * time.Second}})
		d := newClient(t, srv, nil).Deliver(t.Context(), message(t, body, "a@example.com"))
		srv.Wait()
		checkResults(t, d, temp(ReasonConnection, StageRcpt, 0, Enhanced{}))
	})
}

func TestDialError(t *testing.T) {
	t.Parallel()
	srv := lmtpfake.New(t, lmtpfake.Script{})
	errDial := errors.New("refused")
	c := newClient(t, srv, func(c *Config) {
		c.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errDial }
	})
	d := c.Deliver(t.Context(), message(t, body, "a@example.com"))
	checkResults(t, d, temp(ReasonConnection, StageConnect, 0, Enhanced{}))
	if !errors.Is(d.Err, errDial) {
		t.Errorf("err = %v", d.Err)
	}
}

func TestNullSender(t *testing.T) {
	t.Parallel()
	m := message(t, body, "a@example.com")
	m.Sender = address.Null()
	d, sess := deliver(t, lmtpfake.Script{}, nil, m)
	checkResults(t, d, ok())
	if sess.Commands[1] != "MAIL FROM:<> BODY=8BITMIME SIZE=24" {
		t.Errorf("MAIL = %q", sess.Commands[1])
	}
}

func TestUTF8Sender(t *testing.T) {
	t.Parallel()
	sender, err := address.ParseReversePath("b\u00fcro@example.net")
	if err != nil {
		t.Fatal(err)
	}
	m := message(t, body, "a@example.com")
	m.Sender = sender
	d, sess := deliver(t, lmtpfake.Script{}, nil, m)
	checkResults(t, d, ok())
	if !strings.HasSuffix(sess.Commands[1], " SMTPUTF8 SIZE=24") {
		t.Errorf("MAIL = %q", sess.Commands[1])
	}
	m = message(t, body, "a@example.com")
	m.Sender = sender
	d, sess = deliver(t, lmtpfake.Script{Caps: []string{"SIZE"}}, nil, m)
	checkResults(t, d, perm(ReasonSMTPUTF8, StageMail, 0, Enhanced{}))
	if len(sess.Commands) != 2 || d.Err == nil {
		t.Errorf("commands %q, err %v", sess.Commands, d.Err)
	}
}

func TestNew(t *testing.T) {
	t.Parallel()
	srv := lmtpfake.New(t, lmtpfake.Script{})
	tests := []struct {
		edit func(*Config)
		want error
	}{
		{func(c *Config) { c.Addr = "lmtp.example.net" }, ErrConfigAddr},
		{func(c *Config) { c.Addr = ":24" }, ErrConfigAddr},
		{func(c *Config) { c.Mode = 2 }, ErrConfigMode},
		{func(c *Config) { c.HeloName = "" }, ErrConfigHelo},
		{func(c *Config) { c.ConnectTimeout = 0 }, ErrConfigTimeouts},
		{func(c *Config) { c.CommandTimeout = -1 }, ErrConfigTimeouts},
		{func(c *Config) { c.DataTimeout = 0 }, ErrConfigTimeouts},
		{func(c *Config) { c.PostDotTimeout = 0 }, ErrConfigTimeouts},
		{func(c *Config) { c.MinDataRate = 0 }, ErrConfigTimeouts},
		{func(c *Config) { c.Groups = []tls.CurveID{tls.X25519} }, pqtls.ErrGroup},
		{func(c *Config) { c.Groups = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256} }, pqtls.ErrGroup},
		{func(c *Config) { c.Groups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519MLKEM768} }, pqtls.ErrGroupRepeat},
	}
	for i, tc := range tests {
		cfg := testConfig(srv)
		tc.edit(&cfg)
		if _, err := New(cfg); !errors.Is(err, tc.want) {
			t.Errorf("%d: New = %v, want %v", i, err, tc.want)
		}
	}
	cfg := testConfig(srv)
	cfg.Groups = []tls.CurveID{tls.SecP256r1MLKEM768}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Groups[0] = tls.X25519
	// No session cache (every connection runs a full ML-KEM exchange) and verification always on (§5.1).
	if c.cfg.ServerName != lmtpfake.ServerName || c.groups[0] != tls.SecP256r1MLKEM768 ||
		c.tls.CurvePreferences[0] != tls.SecP256r1MLKEM768 || c.tls.MinVersion != tls.VersionTLS13 ||
		c.tls.MaxVersion != tls.VersionTLS13 || c.tls.ClientSessionCache != nil || c.tls.InsecureSkipVerify {
		t.Errorf("client %+v", c)
	}
}

func TestValidHelo(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"bridge.example.net": true, "a": true, "a-b.c9": true, strings.Repeat("a", 63): true,
		strings.Repeat("a.", 126) + "a": true,
		"":                              false, ".a": false, "a.": false, "a..b": false, "-a": false, "a-": false, "a-.b": false,
		"a.-b": false, "a_b": false, "a b": false, strings.Repeat("a", 64): false,
		strings.Repeat("a.", 127): false, "[192.0.2.1]": false, "\u00fc.example": false,
	} {
		if got := validHelo(s); got != want {
			t.Errorf("validHelo(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestInvalidMessage(t *testing.T) {
	t.Parallel()
	srv := lmtpfake.New(t, lmtpfake.Script{})
	c := newClient(t, srv, nil)
	tests := []struct {
		edit func(*Message)
		want error
	}{
		{func(m *Message) { m.Recipients = nil }, ErrNoRecipients},
		{func(m *Message) { m.Sender = address.Address{} }, ErrSender},
		{func(m *Message) { m.Recipients[0] = address.Address{} }, ErrRecipient},
		{func(m *Message) { m.Recipients[0] = address.Null() }, ErrRecipient},
		{func(m *Message) { m.Body = nil }, ErrBody},
		{func(m *Message) { m.BodySize = -1 }, ErrBody},
		{func(m *Message) { m.BodySize = MaxBodySize + 1 }, ErrBody},
		{func(m *Message) { m.TraceID = "ABC" }, ErrTraceID},
		{func(m *Message) { m.TraceID = "a-b" }, ErrTraceID},
		{func(m *Message) { m.TraceID = strings.Repeat("a", 129) }, ErrTraceID},
	}
	for i, tc := range tests {
		m := message(t, body, "a@example.com")
		tc.edit(&m)
		d := c.Deliver(t.Context(), m)
		if !errors.Is(d.Err, tc.want) || d.Committed {
			t.Errorf("%d: err %v, want %v", i, d.Err, tc.want)
		}
		for _, r := range d.Recipients {
			if r != (Result{Reason: ReasonInvalidMessage}) {
				t.Errorf("%d: result %+v", i, r)
			}
		}
	}
	if n := len(srv.Sessions()); n != 0 {
		t.Errorf("%d connections for invalid messages", n)
	}
}

// TestNoReplyTextOrAddresses is invariant 1 for this package: nothing the client returns holds reply text
// or an address, on success or failure.
func TestNoReplyTextOrAddresses(t *testing.T) {
	t.Parallel()
	const canary = "zqxcanary"
	rcpt := canary + "@example.com"
	scripts := []lmtpfake.Script{
		{Rcpt: []string{"550 5.1.1 <" + rcpt + "> " + canary}},
		{Replies: []string{"250 2.0.0 <" + rcpt + "> " + canary}},
		{Replies: []string{"452 4.2.2 <" + rcpt + "> " + canary}},
		{Mail: "550 5.7.1 " + canary},
		{Greeting: "554 " + canary},
		{LHLO: "250-" + canary + "\r\n250 " + canary},
		{Mail: "250-" + canary + "\r\n251 " + canary},
		// Every reply-parser error path, and each early end of the transaction.
		{Greeting: canary},         // malformed: no code
		{Greeting: "220" + canary}, // malformed: no separator
		{Mail: "250 " + canary + strings.Repeat("x", maxReplyLine)}, // too long
		{Replies: []string{"25" + canary}},
		{Rcpt: []string{"421 4.3.2 <" + rcpt + "> " + canary}},
		{Mail: "421 4.3.2 <" + rcpt + "> " + canary},
		{Data: "554 5.5.1 <" + rcpt + "> " + canary},
		{Replies: []string{lmtpfake.Drop}},
	}
	for i, s := range scripts {
		d, _ := deliver(t, s, nil, message(t, body, rcpt))
		for _, out := range []string{fmt.Sprintf("%+v", d), fmt.Sprintf("%#v", d), fmt.Sprint(d.Err)} {
			if strings.Contains(out, canary) {
				t.Errorf("script %d: canary in %q", i, out)
			}
		}
	}
	// Positive control: the canary is caught when present.
	if out := fmt.Sprint(&Error{err: errors.New(canary)}); !strings.Contains(out, canary) {
		t.Error("positive control failed")
	}
}

// TestServerHangup covers writes failing because the server closed the connection.
func TestServerHangup(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("0123456789abcde\n", 8<<10) // 128 KiB, well past the write buffer
	tests := []struct {
		name    string
		script  lmtpfake.Script
		payload string
		want    Result
	}{
		{
			"after the greeting",
			lmtpfake.Script{Hangup: map[lmtpfake.Step]bool{lmtpfake.StepGreeting: true}},
			body,
			temp(ReasonConnection, StageLHLO, 0, Enhanced{}),
		},
		{
			"after MAIL",
			lmtpfake.Script{Hangup: map[lmtpfake.Step]bool{lmtpfake.StepMail: true}},
			body,
			temp(ReasonConnection, StageRcpt, 0, Enhanced{}),
		},
		{
			"after a rejected MAIL, before QUIT",
			lmtpfake.Script{Mail: "550 5.7.1 No", Hangup: map[lmtpfake.Step]bool{lmtpfake.StepMail: true}},
			body,
			perm(ReasonRejected, StageMail, 550, Enhanced{5, 7, 1}),
		},
		{
			"after the 354",
			lmtpfake.Script{Hangup: map[lmtpfake.Step]bool{lmtpfake.StepData: true}},
			big,
			temp(ReasonConnection, StageBody, 0, Enhanced{}),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, _ := deliver(t, tc.script, nil, message(t, tc.payload, "a@example.com"))
			checkResults(t, d, tc.want)
			if d.Committed {
				t.Error("committed")
			}
		})
	}
}

// hangupReader hangs up the server when the body ends, so that the write carrying the "." fails.
type hangupReader struct {
	r   io.Reader
	srv *lmtpfake.Server
}

func (h *hangupReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if errors.Is(err, io.EOF) {
		h.srv.HangupAll()
	}
	return n, err //nolint:wrapcheck // A test reader passes the underlying reader's errors through.
}

func TestDotWriteFails(t *testing.T) {
	t.Parallel()
	srv := lmtpfake.New(t, lmtpfake.Script{})
	m := message(t, body, "a@example.com")
	m.Body = &hangupReader{r: strings.NewReader(body), srv: srv}
	d := newClient(t, srv, nil).Deliver(t.Context(), m)
	srv.Wait()
	checkResults(t, d, temp(ReasonConnection, StageDot, 0, Enhanced{}))
	if !d.Committed || srv.Sessions()[0].Committed {
		t.Errorf("committed: client %v, server %v", d.Committed, srv.Sessions()[0].Committed)
	}
}

// TestDotWithinContextDeadline checks that a context deadline before the command timeout still allows the
// "." while it hasn't passed.
func TestDotWithinContextDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		srv := lmtpfake.New(t, lmtpfake.Script{Delay: map[lmtpfake.Step]time.Duration{lmtpfake.StepDot: 4 * time.Second}})
		d := newClient(t, srv, nil).Deliver(ctx, message(t, body, "a@example.com"))
		srv.Wait()
		checkResults(t, d, ok())
	})
}

// TestDotWriteBoundedByContextDeadline is invariant 5 at the commit point: the write carrying the final "."
// gets a deadline no later than the context's (design §3.5 step 4), so a server that stops reading can't
// make the "." arrive after the shutdown deadline.
func TestDotWriteBoundedByContextDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		// The server stops reading after the 354, past the context deadline but within CommandTimeout (5 s).
		srv := lmtpfake.New(t, lmtpfake.Script{Delay: map[lmtpfake.Step]time.Duration{lmtpfake.StepPayload: 4 * time.Second}})
		start := time.Now()
		d := newClient(t, srv, nil).Deliver(ctx, message(t, body, "a@example.com"))
		srv.Wait()
		if srv.Sessions()[0].Committed {
			t.Error("the server received the final \".\" after the context deadline")
		}
		checkResults(t, d, temp(ReasonConnection, StageDot, 0, Enhanced{}))
		if !d.Committed {
			t.Error("the write of the \".\" was attempted, so the delivery must count as committed")
		}
		if el := time.Since(start); el < 3*time.Second {
			t.Errorf("gave up after %v, before the context deadline", el)
		}
	})
}

// TestDotWriteCutByCancellation is invariant 5 when the shutdown bound arrives as a cancellation, not a
// deadline (the queue's handler contexts exist before SIGTERM, design §3.11): ctx ending while the write
// carrying the "." is blocked cuts that write, so the server never gets the "." after it.
func TestDotWriteCutByCancellation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// The server stops reading after the 354 for longer than the cancellation takes to arrive, but
		// within CommandTimeout (5 s).
		srv := lmtpfake.New(t, lmtpfake.Script{Delay: map[lmtpfake.Step]time.Duration{lmtpfake.StepPayload: 4 * time.Second}})
		m := message(t, body, "a@example.com")
		start := time.Now()
		m.Body = &cancelAfterReader{r: strings.NewReader(body), cancel: cancel, after: 3 * time.Second}
		d := newClient(t, srv, nil).Deliver(ctx, m)
		el := time.Since(start)
		srv.Wait()
		if srv.Sessions()[0].Committed {
			t.Error("the server received the final \".\" after the cancellation")
		}
		checkResults(t, d, temp(ReasonConnection, StageDot, 0, Enhanced{}))
		if !d.Committed {
			t.Error("the write of the \".\" was attempted, so the delivery must count as committed")
		}
		if el != 3*time.Second {
			t.Errorf("gave up after %v, want 3s", el)
		}
	})
}

// cancelAfterReader returns its body, and at io.EOF schedules cancel for after, so the cancellation lands
// while the client writes the ".".
type cancelAfterReader struct {
	r      io.Reader
	cancel context.CancelFunc
	after  time.Duration
}

func (c *cancelAfterReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if errors.Is(err, io.EOF) {
		time.AfterFunc(c.after, c.cancel)
	}
	return n, err //nolint:wrapcheck // A test reader passes the underlying reader's errors through.
}

// TestErrorAfterCommitIsNotAbort checks that once the "." is sent, a cancelled context doesn't turn a
// connection failure into an abort: the result reports what happened to the replies.
func TestErrorAfterCommitIsNotAbort(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		srv := lmtpfake.New(t, lmtpfake.Script{
			Replies: []string{lmtpfake.Drop},
			Delay:   map[lmtpfake.Step]time.Duration{lmtpfake.StepDot: 2 * time.Second},
		})
		time.AfterFunc(time.Second, cancel)
		d := newClient(t, srv, nil).Deliver(ctx, message(t, body, "a@example.com"))
		srv.Wait()
		checkResults(t, d, temp(ReasonConnection, StageDot, 0, Enhanced{}))
		if !d.Committed || errors.Is(d.Err, context.Canceled) {
			t.Errorf("delivery %+v", d)
		}
	})
}

// TestDataDeadlineScalesWithSize checks the DATA deadline: DataTimeout plus the declared size over
// MinDataRate (design §3.5).
func TestDataDeadlineScalesWithSize(t *testing.T) {
	t.Parallel()
	payload := strings.Repeat("0123456789abcde\n", 4<<10) // 64 KiB, past the 32 KiB write buffer
	for _, tc := range []struct {
		rate int64
		want Result
	}{
		{1 << 10, ok()}, // 1 s + 64 s: three 10 s reads fit
		{1 << 20, temp(ReasonConnection, StageBody, 0, Enhanced{})}, // 1 s + 0 s: the first flush at 10 s fails
	} {
		synctest.Test(t, func(t *testing.T) {
			m := message(t, payload, "a@example.com")
			m.BodySize = int64(len(payload) + 4<<10) // after CRLF conversion
			m.Body = &slowReader{r: strings.NewReader(payload), delay: 10 * time.Second}
			srv := lmtpfake.New(t, lmtpfake.Script{})
			d := newClient(t, srv, func(c *Config) {
				c.DataTimeout, c.MinDataRate, c.CommandTimeout = time.Second, tc.rate, time.Minute
			}).Deliver(t.Context(), m)
			srv.Wait()
			checkResults(t, d, tc.want)
		})
	}
}

// TestConnectTimeout checks that the dial and the TLS handshake are bounded by ConnectTimeout even when the
// caller's context has no deadline.
func TestConnectTimeout(t *testing.T) {
	t.Parallel()
	dials := map[string]func(context.Context, string, string) (net.Conn, error){
		"dial hangs": func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, context.Cause(ctx)
		},
		"handshake hangs": func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				_, _ = io.Copy(io.Discard, server)
				_ = server.Close()
			}()
			return client, nil
		},
	}
	for name, dial := range dials {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := lmtpfake.New(t, lmtpfake.Script{})
				start := time.Now()
				d := newClient(t, srv, func(c *Config) { c.Dial = dial }).Deliver(t.Context(),
					message(t, body, "a@example.com"))
				checkResults(t, d, temp(ReasonConnection, StageConnect, 0, Enhanced{}))
				if el := time.Since(start); el != 5*time.Second {
					t.Errorf("gave up after %v, want the 5 s ConnectTimeout", el)
				}
			})
		})
	}
}

// TestCertificateTextNotInError keeps server-chosen certificate names out of the error message (invariant
// 1): x509 hostname errors list every name in the certificate.
func TestCertificateTextNotInError(t *testing.T) {
	t.Parallel()
	d, _ := deliver(t, lmtpfake.Script{}, func(c *Config) {
		c.Addr, c.Dial, c.ServerName = "", nil, "other.example.net"
	}, message(t, body, "a@example.com"))
	var verify *tls.CertificateVerificationError
	if !errors.As(d.Err, &verify) || !strings.Contains(verify.Error(), lmtpfake.ServerName) {
		t.Fatalf("positive control: err %v", d.Err)
	}
	msg := d.Err.Error()
	if strings.Contains(msg, lmtpfake.ServerName) || msg != "lmtp: connect: tls_verify: certificate not valid for the server name" {
		t.Errorf("message %q", msg)
	}
}

func TestCertProblem(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]string{
		x509.HostnameError{}:                                                  "certificate not valid for the server name",
		x509.UnknownAuthorityError{}:                                          "certificate signed by an unknown authority",
		x509.CertificateInvalidError{Reason: x509.Expired}:                    "certificate invalid (expired or not yet valid)",
		x509.CertificateInvalidError{Reason: x509.CANotAuthorizedForThisName}: "certificate invalid (CA not authorised)",
		x509.CertificateInvalidError{Reason: x509.IncompatibleUsage}:          "certificate invalid (incompatible key usage)",
		x509.CertificateInvalidError{Reason: x509.TooManyIntermediates}:       "certificate invalid (other)",
		errors.New("x"): "certificate verification failed",
	} {
		if got := certProblem(err); got != want {
			t.Errorf("certProblem(%T) = %q, want %q", err, got, want)
		}
	}
}

// ctxReader cancels the context after its first read and then keeps returning data, as a body that would
// never end.
type ctxReader struct{ cancel context.CancelFunc }

func (c ctxReader) Read(p []byte) (int, error) {
	c.cancel()
	return copy(p, "endless\n"), nil
}

// TestBodyReadsStopOnCancel: the context is checked between body reads, so an endless body can't hold the
// delivery once it has been cancelled.
func TestBodyReadsStopOnCancel(t *testing.T) {
	t.Parallel()
	for _, size := range []int64{int64(len(body)), 1} { // streaming, and measuring after an overflow
		ctx, cancel := context.WithCancel(t.Context())
		m := message(t, body, "a@example.com")
		m.Body, m.BodySize = ctxReader{cancel}, size
		srv := lmtpfake.New(t, lmtpfake.Script{})
		d := newClient(t, srv, nil).Deliver(ctx, m)
		srv.Wait()
		checkResults(t, d, temp(ReasonAborted, StageBody, 0, Enhanced{}))
		if d.Committed || !errors.Is(d.Err, context.Canceled) {
			t.Errorf("size %d: delivery %+v", size, d)
		}
	}
}
