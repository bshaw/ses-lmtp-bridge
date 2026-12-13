// SPDX-License-Identifier: MIT

package lmtpfake

import (
	"crypto/tls"
	"io"
	"slices"
	"testing"
)

// quietTB records errors instead of failing the test, so that a violation the server is meant to report
// doesn't fail this test at cleanup.
type quietTB struct {
	testing.TB
}

func (quietTB) Errorf(string, ...any) {}

// TestStrictness checks the fake's own oracle (design §10): a bare CR or LF, an unstuffed '.', or more than
// the declared SIZE is a violation, and a clean payload is not.
func TestStrictness(t *testing.T) {
	t.Parallel()
	noSize := []string{"8BITMIME", "SMTPUTF8"}
	tests := []struct {
		name, size, payload, message string
		want                         []string
		caps                         []string // nil: DefaultCaps
		rcpt                         string   // "": b@example.com
	}{
		{"clean", "SIZE=4", "ok\r\n", "ok\r\n", nil, nil, ""},
		{"stuffed dot", "SIZE=4", "..x\r\n", ".x\r\n", nil, nil, ""},
		{"no SIZE", "", "abcdef\r\n", "abcdef\r\n", nil, noSize, ""},
		{"UTF-8 with SMTPUTF8", "SIZE=4 SMTPUTF8", "ok\r\n", "ok\r\n", nil, nil, "b\u00fc@example.com"},
		{"SIZE not advertised", "SIZE=4", "ok\r\n", "ok\r\n", []string{"SIZE= without the SIZE capability"}, noSize, ""},
		{"SIZE missing", "", "ok\r\n", "ok\r\n", []string{"no SIZE= although SIZE is advertised"}, nil, ""},
		{
			"8BITMIME not advertised", "SIZE=4 BODY=8BITMIME", "ok\r\n", "ok\r\n",
			[]string{"BODY= without the 8BITMIME capability"},
			[]string{"SIZE", "SMTPUTF8"},
			"",
		},
		{
			"SMTPUTF8 not advertised", "SIZE=4 SMTPUTF8", "ok\r\n", "ok\r\n",
			[]string{"SMTPUTF8 without the capability"},
			[]string{"SIZE"},
			"",
		},
		{
			"UTF-8 RCPT without SMTPUTF8", "SIZE=4", "ok\r\n", "ok\r\n",
			[]string{"UTF-8 RCPT without SMTPUTF8 on MAIL (RFC 6531 §3.4)"},
			nil, "b\u00fc@example.com",
		},
		{"bare LF", "SIZE=10", "a\nb\r\n", "a\nb\r\n", []string{"bare CR or LF in DATA"}, nil, ""},
		{"bare CR", "SIZE=10", "a\rb\r\n", "a\rb\r\n", []string{"bare CR or LF in DATA"}, nil, ""},
		{"unstuffed dot", "SIZE=10", ".x\r\n", "x\r\n", []string{"line starts with an unstuffed '.'"}, nil, ""},
		{"over SIZE", "SIZE=5", "abcdef\r\n", "abcdef\r\n", []string{"received more than the declared SIZE"}, nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := New(quietTB{t}, Script{Caps: tc.caps})
			rcpt := tc.rcpt
			if rcpt == "" {
				rcpt = "b@example.com"
			}
			raw, err := srv.Dial(t.Context(), "tcp", "")
			if err != nil {
				t.Fatal(err)
			}
			c := tls.Client(raw, &tls.Config{
				MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
				RootCAs: srv.RootCAs(), ServerName: ServerName,
			})
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = io.Copy(io.Discard, c)
			}()
			conv := "LHLO client.example.net\r\nMAIL FROM:<a@example.net> " + tc.size + "\r\n" +
				"RCPT TO:<" + rcpt + ">\r\nDATA\r\n" + tc.payload + ".\r\nQUIT\r\n"
			if _, err := io.WriteString(c, conv); err != nil {
				t.Fatal(err)
			}
			<-done
			_ = raw.Close()
			srv.Wait()
			sess := srv.Sessions()[0]
			if !slices.Equal(sess.Violations, tc.want) || !sess.Committed || string(sess.Message) != tc.message {
				t.Errorf("violations %q, committed %v, message %q", sess.Violations, sess.Committed, sess.Message)
			}
		})
	}
}

// TestMailParams reads MAIL parameters only after the path: a quoted local part may contain spaces and
// look like a parameter.
func TestMailParams(t *testing.T) {
	t.Parallel()
	cmd := `MAIL FROM:<"x SIZE=5 SMTPUTF8"@example.net> BODY=8BITMIME SIZE=24`
	if got := mailParams(cmd); !slices.Equal(got, []string{"BODY=8BITMIME", "SIZE=24"}) {
		t.Errorf("mailParams = %q", got)
	}
	if n := declaredSize(cmd); n != 24 {
		t.Errorf("declaredSize = %d", n)
	}
	if n := declaredSize("MAIL FROM:<a@example.net>"); n != -1 {
		t.Errorf("declaredSize without SIZE = %d", n)
	}
}
