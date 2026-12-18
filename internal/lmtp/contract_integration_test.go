// SPDX-License-Identifier: MIT

//go:build integration

package lmtp_test

import (
	"bytes"
	"crypto/x509"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/dovecot"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/lmtpfake"
)

// A contract scenario runs the same delivery against real Dovecot and against lmtpfake scripted with
// Dovecot's replies, and expects the same per-recipient results from both (design §10). The scripts
// keep lmtpfake honest: if Dovecot changes a code or the stage it replies at, the scenario fails.
type scenario struct {
	name   string
	sender string // "" is the null sender
	rcpts  []string
	size   int // the message size in bytes
	script lmtpfake.Script
	want   []lmtp.Result
}

const quotaText = " Quota exceeded (mailbox for user is full)"

var (
	delivered = lmtp.Result{
		Outcome: lmtp.Delivered, Stage: lmtp.StageDot, Code: 250, Enhanced: lmtp.Enhanced{Class: 2},
	}
	noUser = lmtp.Result{
		Outcome: lmtp.Permanent, Reason: lmtp.ReasonRcptRejected, Stage: lmtp.StageRcpt, Code: 550,
		Enhanced: lmtp.Enhanced{Class: 5, Subject: 1, Detail: 1},
	}
	tooLarge       = lmtp.Result{Outcome: lmtp.Permanent, Reason: lmtp.ReasonTooLarge, Stage: lmtp.StageMail}
	storedTooLarge = lmtp.Result{
		Outcome: lmtp.Temporary, Reason: lmtp.ReasonTempReply, Stage: lmtp.StageDot, Code: 451,
		Enhanced: lmtp.Enhanced{Class: 4, Subject: 2},
	}
)

// quota is a full mailbox: 552 5.2.2 (temporary under the default quota policy) or 452 4.2.2.
func quota(stage lmtp.Stage, class uint16) lmtp.Result {
	return lmtp.Result{
		Outcome: lmtp.Temporary, Reason: lmtp.ReasonQuota, Stage: stage, Code: int(class)*100 + 52,
		Enhanced: lmtp.Enhanced{Class: class, Subject: 2, Detail: 2},
	}
}

var contract = map[dovecot.Profile][]scenario{
	dovecot.Default: {
		{
			name:   "recipients",
			sender: "sender@example.net",
			rcpts:  []string{"alice@example.com", "nobody@example.com", "alice+tag@example.com", "ALICE@Example.COM"},
			size:   200,
			script: lmtpfake.Script{
				Rcpt: []string{"", "550 5.1.1 <nobody@example.com> User doesn't exist: nobody@example.com"},
			},
			want: []lmtp.Result{delivered, noUser, delivered, delivered},
		},
		{
			name:  "null sender",
			rcpts: []string{"carol@example.com"},
			size:  200,
			want:  []lmtp.Result{delivered},
		},
		{
			name:   "no such user",
			sender: "sender@example.net",
			rcpts:  []string{"nobody@example.com"},
			size:   200,
			script: lmtpfake.Script{
				Rcpt: []string{"550 5.1.1 <nobody@example.com> User doesn't exist: nobody@example.com"},
			},
			want: []lmtp.Result{noUser},
		},
		{
			name:   "utf-8 recipient",
			sender: "sender@example.net",
			rcpts:  []string{"bob.ünicode@example.com"},
			size:   200,
			want:   []lmtp.Result{delivered},
		},
		{
			name:   "quota after data",
			sender: "sender@example.net",
			rcpts:  []string{"full@example.com", "alice@example.com"},
			size:   200,
			script: lmtpfake.Script{Replies: []string{"552 5.2.2 <full@example.com>" + quotaText}},
			want:   []lmtp.Result{quota(lmtp.StageDot, 5), delivered},
		},
		{
			name:   "large message",
			sender: "sender@example.net",
			rcpts:  []string{"alice@example.com"},
			size:   256 << 10,
			want:   []lmtp.Result{delivered},
		},
	},
	dovecot.RcptCheck: {
		{
			name:   "quota at rcpt",
			sender: "sender@example.net",
			rcpts:  []string{"full@example.com", "alice@example.com"},
			size:   200,
			script: lmtpfake.Script{Rcpt: []string{"552 5.2.2 <full@example.com>" + quotaText}},
			want:   []lmtp.Result{quota(lmtp.StageRcpt, 5), delivered},
		},
	},
	dovecot.TempFail: {
		{
			name:   "quota temporary",
			sender: "sender@example.net",
			rcpts:  []string{"full@example.com", "alice@example.com"},
			size:   200,
			script: lmtpfake.Script{Replies: []string{"452 4.2.2 <full@example.com>" + quotaText}},
			want:   []lmtp.Result{quota(lmtp.StageDot, 4), delivered},
		},
	},
	dovecot.Limits: {
		{
			// Dovecot adds its own headers before it applies the limit, so a message that fits the
			// advertised SIZE can still be over it once stored, and Dovecot reports that as temporary.
			name:   "at the size limit",
			sender: "sender@example.net",
			rcpts:  []string{"alice@example.com", "carol@example.com"},
			size:   1024,
			script: lmtpfake.Script{
				Caps: limitsCaps, Replies: []string{"451 4.2.0 <alice@example.com> Temporary error", "451 4.2.0 <carol@example.com> Temporary error"},
			},
			want: []lmtp.Result{storedTooLarge, storedTooLarge},
		},
		{
			name:   "under the size limit",
			sender: "sender@example.net",
			rcpts:  []string{"alice@example.com", "carol@example.com"},
			size:   300,
			script: lmtpfake.Script{Caps: limitsCaps},
			want:   []lmtp.Result{delivered, delivered},
		},
		{
			name:   "over the size limit",
			sender: "sender@example.net",
			rcpts:  []string{"alice@example.com", "carol@example.com"},
			size:   1025,
			script: lmtpfake.Script{Caps: limitsCaps},
			want:   []lmtp.Result{tooLarge, tooLarge},
		},
	},
}

var limitsCaps = []string{"8BITMIME", "CHUNKING", "ENHANCEDSTATUSCODES", "PIPELINING", "SIZE 1024", "SMTPUTF8"}

func TestContract(t *testing.T) {
	t.Parallel()
	for profile, scenarios := range contract {
		t.Run(string(profile), func(t *testing.T) {
			t.Parallel()
			srv := dovecot.Start(t, profile)
			// The fake's capabilities must be Dovecot's: some change only what the client sends, not a result.
			wantCaps := lmtpfake.DefaultCaps
			if profile == dovecot.Limits {
				wantCaps = limitsCaps
			}
			if got := srv.Caps(t); !slices.Equal(got, wantCaps) {
				t.Errorf("dovecot advertises %q, lmtpfake %q", got, wantCaps)
			}
			for _, sc := range scenarios {
				t.Run(sc.name, func(t *testing.T) {
					fake := lmtpfake.New(t, sc.script)
					got := deliver(t, sc, fake.Listen(), lmtpfake.ServerName, fake.RootCAs())
					check(t, "lmtpfake", got, sc.want)
					got = deliver(t, sc, srv.Addr, dovecot.ServerName, srv.RootCAs)
					check(t, "dovecot", got, sc.want)
				})
			}
		})
	}
}

// deliver sends the scenario's message over implicit TLS and returns the per-recipient results.
func deliver(t *testing.T, sc scenario, addr, serverName string, roots *x509.CertPool) []lmtp.Result {
	t.Helper()
	c, err := lmtp.New(lmtp.Config{
		Addr: addr, ServerName: serverName, RootCAs: roots, HeloName: "bridge.example.net",
		ConnectTimeout: 10 * time.Second, CommandTimeout: 10 * time.Second, DataTimeout: 10 * time.Second,
		MinDataRate: 1 << 20, PostDotTimeout: 20 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	sender := address.Null()
	if sc.sender != "" {
		sender = parse(t, sc.sender)
	}
	m := lmtp.Message{Sender: sender, Body: bytes.NewReader(body(sc.size)), BodySize: int64(sc.size)}
	for _, r := range sc.rcpts {
		m.Recipients = append(m.Recipients, parse(t, r))
	}
	return c.Deliver(t.Context(), m).Recipients
}

func parse(t *testing.T, s string) address.Address {
	t.Helper()
	a, err := address.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// body returns a message of exactly size bytes, ending in CRLF; size must leave room for the headers.
func body(size int) []byte {
	const head = "From: sender@example.net\r\nTo: alice@example.com\r\nSubject: contract\r\n\r\n"
	var b bytes.Buffer
	b.WriteString(head)
	for rem := size - b.Len(); rem > 0; rem = size - b.Len() {
		n := min(76, rem-2)
		if rem-(n+2) == 1 { // leave room for a last line of at least CRLF
			n--
		}
		b.WriteString(strings.Repeat("x", n) + "\r\n")
	}
	if b.Len() != size {
		panic("contract: message size too small for the headers")
	}
	return b.Bytes()
}

func check(t *testing.T, server string, got, want []lmtp.Result) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %d results, want %d", server, len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s: recipient %d: got %+v, want %+v", server, i, got[i], want[i])
		}
	}
}
