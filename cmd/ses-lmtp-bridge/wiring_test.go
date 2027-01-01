// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/bridge"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/lmtpfake"
)

// serveOne runs the daemon until it has handled the harness's message.
func serveOne(t *testing.T, h *harness) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	code := h.start(ctx)
	<-h.src.started
	cancel() // the message in flight still finishes (design §3.11)
	if c := wait(t, code); c != exitOK {
		t.Errorf("exit code = %d, want %d", c, exitOK)
	}
}

// TestServePolicies checks that the configured filter (§9 case 40) and verdict policies (§3.8) reach the bridge,
// each in its own place: swapping or dropping one would read another bucket's objects or deliver a virus.
func TestServePolicies(t *testing.T) {
	t.Parallel()
	const good, bad = `{"status":"PASS"}`, `{"status":"FAIL"}`
	for _, tt := range []struct {
		name     string
		env      map[string]string
		old, new string // an edit to the notification
		reason   string // "" means delivered
	}{
		{"expected bucket, prefix and topic", map[string]string{
			"S3_BUCKET": "example-inbound-mail", "SNS_TOPIC_ARN": "arn:aws:sns:eu-west-1:111122223333:ses-inbound",
		}, "", "", ""},
		{"other bucket", map[string]string{"S3_BUCKET": "example-other-mail"}, "", "", "unsupported_notification"},
		{"other topic", map[string]string{"SNS_TOPIC_ARN": "arn:aws:sns:eu-west-1:111122223333:other"}, "", "", "unsupported_notification"},
		{"virus, defaults", nil, `"virusVerdict":` + good, `"virusVerdict":` + bad, "virus"},
		{"spam, defaults", nil, `"spamVerdict":` + good, `"spamVerdict":` + bad, ""},
		{
			"virus delivered",
			map[string]string{"VIRUS_VERDICT_POLICY": "deliver", "SPAM_VERDICT_POLICY": "dlq"},
			`"virusVerdict":` + good, `"virusVerdict":` + bad, "",
		},
		{"spam to the DLQ", map[string]string{"SPAM_VERDICT_POLICY": "dlq"}, `"spamVerdict":` + good, `"spamVerdict":` + bad, "spam"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, lmtpfake.Script{}, tt.env)
			body := h.src.msgs[0].Body
			if !strings.Contains(body, tt.old) {
				t.Fatalf("the notification lacks %s", tt.old)
			}
			h.src.msgs[0].Body = strings.Replace(body, tt.old, tt.new, 1)
			serveOne(t, h)
			want := []string{"delete"}
			if tt.reason != "" {
				want = []string{"dlq", "delete"}
			}
			if got := h.set.list(); !slices.Equal(got, want) {
				t.Errorf("settled %v, want %v", got, want)
			}
			if tt.reason != "" && (len(h.set.dlq) != 1 || h.set.dlq[0].Reason != tt.reason) {
				t.Errorf("DLQ %+v, want reason %s", h.set.dlq, tt.reason)
			}
			if h.obj.wasDeleted() != (tt.reason == "") {
				t.Errorf("object deleted = %v", h.obj.wasDeleted())
			}
			h.checkLogs()
		})
	}
}

// TestServeTraceHeader checks that TRACE_HEADER reaches the bridge, and that it's off by default (design §3.5).
func TestServeTraceHeader(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		env  map[string]string
		want string
	}{
		"default": {nil, testBody},
		"on":      {map[string]string{"TRACE_HEADER": "true"}, "X-SES-Bridge-Id: " + testID + "\r\n" + testBody},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, lmtpfake.Script{}, tt.env)
			serveOne(t, h)
			h.lm.Wait()
			if s := h.lm.Sessions(); len(s) != 1 || string(s[0].Message) != tt.want {
				t.Errorf("sessions = %+v, want one delivery of %q", s, tt.want)
			}
		})
	}
}

// boundSettler notes how long its DLQ send may take.
type boundSettler struct {
	*settler
	bound time.Duration
}

func (s *boundSettler) SendToDLQ(ctx context.Context, e queue.DLQEntry) error {
	if d, ok := ctx.Deadline(); ok {
		s.bound = time.Until(d)
	}
	return s.settler.SendToDLQ(ctx, e)
}

// TestRecordTimeoutWired checks that recording gets what the LMTP client's reply timeout leaves of
// POST_DOT_TIMEOUT (design §3.6 step 2): more, and a shutdown could outlast terminationGracePeriodSeconds.
func TestRecordTimeoutWired(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, lmtpfake.Script{}, map[string]string{"POST_DOT_TIMEOUT": "30s"})
		client, err := lmtp.New(h.cfg.LMTP)
		if err != nil {
			t.Fatal(err)
		}
		b, err := newBridge(h.cfg, client, backend{objects: h.obj, retention: h.retention}, obs.NewRegistry(),
			obs.NewLogger(h.logs, h.cfg.LogLevel))
		if err != nil {
			t.Fatal(err)
		}
		s := &boundSettler{settler: h.set}
		m := h.src.msgs[0]
		m.Settle = s
		m.Body = strings.Replace(m.Body, `"virusVerdict":{"status":"PASS"}`, `"virusVerdict":{"status":"FAIL"}`, 1)
		b.Handle(t.Context(), m)
		if want := 30*time.Second - h.cfg.LMTP.PostDotTimeout; s.bound != want || want <= 0 {
			t.Errorf("recording bounded by %v, want %v", s.bound, want)
		}
	})
}

// TestMetricsDocumented checks that every metric the usage guide names, its recommended alerts included, is one the
// bridge exports, so a rename can't silently break an operator's alert.
func TestMetricsDocumented(t *testing.T) {
	t.Parallel()
	reg := obs.NewRegistry()
	newMainMetrics(reg)
	bridge.NewMetrics(reg)
	var out bytes.Buffer
	if _, err := reg.WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := regexp.MustCompile(`seslmtp_[a-z_]+`).FindAllString(string(doc), -1)
	if len(documented) == 0 {
		t.Fatal("docs/usage.md names no metrics")
	}
	for _, name := range documented {
		if !strings.Contains(out.String(), "# HELP "+name+" ") {
			t.Errorf("docs/usage.md names %s, which the bridge doesn't export", name)
		}
	}
}
