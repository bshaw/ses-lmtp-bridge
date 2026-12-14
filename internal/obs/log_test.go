// SPDX-License-Identifier: MIT

package obs_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
)

// lines decodes the JSON lines in b.
func lines(t *testing.T, b *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for l := range strings.Lines(b.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not a JSON line: %q: %v", l, err)
		}
		out = append(out, m)
	}
	return out
}

func TestToken(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 128)
	for _, tc := range []struct {
		in, want string
	}{
		{"0100018f-abcd-ef01", "0100018f-abcd-ef01"},
		{"AccessDenied", "AccessDenied"},
		{"X25519MLKEM768", "X25519MLKEM768"},
		{"a.b_c-d", "a.b_c-d"},
		{long, long},
		{long + "a", obs.Invalid},
		{"", obs.Invalid},
		{"bob@example.com", obs.Invalid},
		{"bob", "bob"}, // a bare word can't be told from a local part; callers log only safe classes
		{"two words", obs.Invalid},
		{`quo"te`, obs.Invalid},
		{"arn:aws:sqs:x", obs.Invalid},
		{"https://example.com/q", obs.Invalid},
		{"mail/abc", obs.Invalid},
		{"tab\there", obs.Invalid},
		{"new\nline", obs.Invalid},
		{"caf\u00e9", obs.Invalid},
		{"<x>", obs.Invalid},
		{"a+b", obs.Invalid},
	} {
		var b bytes.Buffer
		obs.NewLogger(&b, config.LevelInfo).Info(t.Context(), "m", obs.Token("k", tc.in))
		got := lines(t, &b)[0]["k"]
		if got != tc.want {
			t.Errorf("Token(%q) logged %q, want %q", tc.in, got, tc.want)
		}
	}
}

var (
	tokenRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	msgRE   = regexp.MustCompile(`^[A-Za-z0-9 .,:;()'_-]{1,256}$`)
)

// logOne logs one line with message msg and token value v, and returns its decoded msg and k fields.
func logOne(t *testing.T, msg, v string) (gotMsg, gotTok any) {
	t.Helper()
	var b bytes.Buffer
	obs.NewLogger(&b, config.LevelInfo).Info(t.Context(), obs.Msg(msg), obs.Token("k", v))
	ls := lines(t, &b)
	if len(ls) != 1 {
		t.Fatalf("%d lines", len(ls))
	}
	return ls[0]["msg"], ls[0]["k"]
}

func FuzzToken(f *testing.F) {
	for _, s := range []string{"abc", "a@b", "", strings.Repeat("x", 129), "café", "a\nb"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, got := logOne(t, "m", s)
		want := obs.Invalid
		if tokenRE.MatchString(s) {
			want = s
		}
		if got != want {
			t.Errorf("Token(%q) logged %q, want %q", s, got, want)
		}
	})
}

func FuzzMsg(f *testing.F) {
	for _, s := range []string{"s3 get failed", "a@b", "", strings.Repeat("x", 257), "x\ny"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, _ := logOne(t, s, "v")
		want := obs.Invalid
		if msgRE.MatchString(s) {
			want = s
		}
		if got != want {
			t.Errorf("Msg(%q) logged %q, want %q", s, got, want)
		}
	})
}

func TestMsg(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in  obs.Msg
		bad bool
	}{
		{"s3 get failed", false},
		{"heartbeat: lost (retrying), done_ok.", false},
		{"queue's DLQ send; failed", false},
		{"", true},
		{"to bob@example.com", true},
		{"line\nbreak", true},
		{`say "hi"`, true},
		{"<bob>", true},
		{"path /x", true},
		{"caf\u00e9", true},
		{obs.Msg(strings.Repeat("a", 256)), false},
		{obs.Msg(strings.Repeat("a", 257)), true},
	} {
		var b bytes.Buffer
		obs.NewLogger(&b, config.LevelInfo).Info(t.Context(), tc.in)
		got := lines(t, &b)[0]["msg"]
		want := string(tc.in)
		if tc.bad {
			want = obs.Invalid
		}
		if got != want {
			t.Errorf("Msg %q logged as %q, want %q", tc.in, got, want)
		}
	}
}

func TestLevels(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		level config.LogLevel
		want  []string
	}{
		{config.LevelDebug, []string{"DEBUG", "INFO", "WARN", "ERROR"}},
		{config.LevelInfo, []string{"INFO", "WARN", "ERROR"}},
		{config.LevelWarn, []string{"WARN", "ERROR"}},
		{config.LevelError, []string{"ERROR"}},
		{0, []string{"INFO", "WARN", "ERROR"}}, // unset means info
	} {
		var b bytes.Buffer
		l := obs.NewLogger(&b, tc.level)
		ctx := t.Context()
		l.Debug(ctx, "d")
		l.Info(ctx, "i")
		l.Warn(ctx, "w")
		l.Error(ctx, "e")
		var got []string
		for _, m := range lines(t, &b) {
			lv, _ := m["level"].(string)
			got = append(got, lv)
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("level %d logged %v, want %v", tc.level, got, tc.want)
		}
	}
}

func TestAttrs(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	at := time.Date(2026, 12, 14, 1, 2, 3, 4, time.UTC)
	l := obs.NewLogger(&b, config.LevelInfo).With(obs.Token("ses_id", "abc123"))
	l.Info(t.Context(), "delivered",
		obs.Int("index", -3), obs.Uint("size", 1<<40), obs.Bool("retry", true),
		obs.Duration("took", 1500*time.Millisecond), obs.Time("at", at))
	m := lines(t, &b)[0]
	want := map[string]any{
		"msg": "delivered", "level": "INFO", "ses_id": "abc123", "index": -3.0, "size": float64(1 << 40),
		"retry": true, "took": 1.5e9, "at": "2026-12-14T01:02:03.000000004Z",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %#v, want %#v", k, m[k], v)
		}
	}
	if _, ok := m["time"]; !ok {
		t.Error("no time")
	}
}

func TestNilLogger(t *testing.T) {
	t.Parallel()
	var l *obs.Logger
	l.With(obs.Int("a", 1)).Error(t.Context(), "x") // doesn't panic
	l.Debug(t.Context(), "x")
}

// TestLoggerCanary logs a distinctive address, subject and reply text through every string path, and checks
// none reaches the output (design §5.2). Messages are covered by TestMsgLiterals instead: a message is a
// literal, so it can't carry mail data. The positive control proves the search would find them.
func TestLoggerCanary(t *testing.T) {
	t.Parallel()
	canaries := []string{"canary.rcpt@example.net", "Subject: canary-subject-7f3a", "250 2.0.0 canary-reply"}
	var b bytes.Buffer
	l := obs.NewLogger(&b, config.LevelDebug)
	for _, c := range canaries {
		l = l.With(obs.Token("with", c))
		l.Debug(t.Context(), "canary", obs.Token("k", c), obs.Token("ok", "fine"))
	}
	for _, c := range canaries {
		if strings.Contains(b.String(), c) {
			t.Errorf("output contains %q:\n%s", c, b.String())
		}
	}
	// Positive control: a token-shaped canary logged through the same logger is found by the same search.
	const tok = "canary-tok-7f3a"
	l.Debug(t.Context(), "canary", obs.Token("k", tok))
	if !strings.Contains(b.String(), tok) {
		t.Fatal("positive control failed")
	}
}
