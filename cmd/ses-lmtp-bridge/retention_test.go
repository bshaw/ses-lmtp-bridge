// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/lmtpfake"
)

// passingReport is design §3.10's worked example: H ≈ 3.5 days, minimum ≈ 33.5 days, and with a 45-day
// lifecycle a redrive window of 45 days − H − 2 days.
var passingReport = queue.Report{
	Horizon: 300000 * time.Second, Minimum: 30*24*time.Hour + 300000*time.Second,
	RedriveWindow: 43*24*time.Hour - 300000*time.Second,
}

// openWith is an opener that returns be or err, and records that it was called.
func openWith(be backend, err error, called *bool) opener {
	return func(context.Context, *config.Config, func(queue.Op, error)) (backend, error) {
		*called = true
		return be, err
	}
}

// TestCheckConfig checks that --check-config connects to AWS, reports the retention checks and exits 1 when
// one fails, without serving.
func TestCheckConfig(t *testing.T) {
	t.Parallel()
	warned := passingReport
	warned.Warned = []queue.Warning{queue.WarnLifecycleMinimum, queue.WarnDLQRetentionMaximum}
	allFailed := queue.Report{Failed: []queue.Check{
		queue.CheckVisibility, queue.CheckRedrivePolicy, queue.CheckRedriveTarget,
		queue.CheckSourceRetention, queue.CheckDLQRetention, queue.CheckLifecycle,
	}}
	tests := []struct {
		name       string
		be         backend
		err        error
		wantCode   int
		wantStdout string
		wantLogs   []string
	}{
		{
			name: "pass", be: backend{retention: passingReport}, wantCode: exitOK,
			wantStdout: "ses-lmtp-bridge: the configuration and both queues pass the checks\n",
			wantLogs:   []string{`"msg":"queue retention checked","horizon":300000000000000,"minimum_lifecycle":2892000000000000}`},
		},
		{
			name: "warn", be: backend{retention: warned}, wantCode: exitOK,
			wantStdout: "ses-lmtp-bridge: the configuration and both queues pass the checks\n",
			wantLogs: []string{
				`"level":"WARN","msg":"S3_LIFECYCLE_DAYS is below the minimum that covers a redrive","check":"lifecycle_below_minimum","minimum_lifecycle":2892000000000000}`,
				`"level":"WARN","msg":"the DLQ's retention is below the 14-day maximum","check":"dlq_retention_below_maximum"}`,
			},
		},
		{
			name: "fail", err: &retentionError{report: allFailed}, wantCode: exitError,
			wantLogs: []string{
				`"msg":"the source queue's visibility timeout must be 10s to 12h","check":"visibility"}`,
				`"msg":"the source queue has no redrive policy the bridge can read","check":"redrive_policy"}`,
				`"msg":"the source queue's redrive policy doesn't target the DLQ_URL queue","check":"redrive_target"}`,
				`"msg":"the source queue's retention is shorter than the retry horizon","check":"source_retention_below_horizon","horizon":0}`,
				`"msg":"the DLQ's retention must exceed the retry horizon by 2 days","check":"dlq_retention_below_horizon","horizon":0}`,
				`"msg":"S3_LIFECYCLE_DAYS must be at least the DLQ's retention plus 2 days","check":"lifecycle_below_dlq_retention"}`,
			},
		},
		{
			name:     "attributes unreadable",
			err:      &errOpen{stage: "queue_attributes", err: &queue.AttributesError{Queue: queue.SourceQueue, Err: statusErr(403)}},
			wantCode: exitError,
			wantLogs: []string{`"msg":"can't read a queue's attributes","queue":"source","class":"auth","status":403}`},
		},
		{
			name: "fail with a horizon",
			err: &retentionError{report: queue.Report{
				Horizon: passingReport.Horizon, Minimum: passingReport.Minimum, Failed: []queue.Check{queue.CheckLifecycle},
			}},
			wantCode: exitError,
			wantLogs: []string{
				`"msg":"queue retention checked","horizon":300000000000000,"minimum_lifecycle":2892000000000000}`,
				`"check":"lifecycle_below_dlq_retention"}`,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr syncBuffer
			var opened bool
			e := env{stdout: &stdout, stderr: &stderr, source: validSource(nil), open: openWith(tt.be, tt.err, &opened)}
			if code := run(t.Context(), []string{"--check-config"}, e); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if !opened {
				t.Error("--check-config didn't connect to AWS")
			}
			if stdout.String() != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
			checkCheckLogs(t, stderr.String(), tt.wantLogs)
		})
	}
}

// checkCheckLogs checks --check-config's logs: each of want, no sign of serving, and no canary.
func checkCheckLogs(t *testing.T, logs string, want []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(logs, w) {
			t.Errorf("logs = %s\nwant %s", logs, w)
		}
	}
	if strings.Contains(logs, `"msg":"started"`) || strings.Contains(logs, "listening") {
		t.Errorf("--check-config served: %s", logs)
	}
	(&harness{t: t}).checkCanaries("logs", logs)
}

// TestServeRetentionFailure checks that a failed retention check stops start-up before anything is
// received or served.
func TestServeRetentionFailure(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	e := h.env()
	var opened bool
	e.open = openWith(backend{}, &retentionError{report: queue.Report{Failed: []queue.Check{queue.CheckLifecycle}}}, &opened)
	if c := serve(t.Context(), h.cfg, e); c != exitError {
		t.Errorf("exit code = %d, want %d", c, exitError)
	}
	logs := h.logs.String()
	if want := `"check":"lifecycle_below_dlq_retention"`; !opened || !strings.Contains(logs, want) {
		t.Errorf("logs = %s, want %s", logs, want)
	}
	if strings.Contains(logs, "listening") || strings.Contains(logs, `"msg":"started"`) {
		t.Errorf("served after a failed check: %s", logs)
	}
	if got := (&retentionError{}).Error(); got != "queue retention checks failed" {
		t.Errorf("Error() = %q", got)
	}
}

// TestServeRetentionWarning checks that serve logs the checks' outcome and exports each warning as a gauge.
func TestServeRetentionWarning(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	h.src.msgs = nil
	h.retention.Warned = []queue.Warning{queue.WarnDLQRetentionMaximum}
	ctx, cancel := context.WithCancel(t.Context())
	code := h.start(ctx)
	<-h.src.started
	metrics := h.scrape("/metrics")
	cancel()
	if c := wait(t, code); c != exitOK {
		t.Errorf("exit code = %d, want %d", c, exitOK)
	}
	for _, want := range []string{
		`seslmtp_retention_warning{check="dlq_retention_below_maximum"} 1` + "\n",
		`seslmtp_retention_warning{check="lifecycle_below_minimum"} 0` + "\n",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics = %s\nwant %s", metrics, want)
		}
	}
	logs := h.logs.String()
	for _, want := range []string{`"msg":"queue retention checked","horizon":300000000000000`, `"check":"dlq_retention_below_maximum"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs = %s\nwant %s", logs, want)
		}
	}
	h.checkLogs()
}

// TestEvaluateRetention checks what openAWS evaluates: the configured BACKOFF_CAP (not AWS_BACKOFF_CAP) and
// S3_LIFECYCLE_DAYS, and a *retentionError for a failed check.
func TestEvaluateRetention(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	const arn = "arn:aws:sqs:eu-west-1:111122223333:ses-inbound-dlq"
	// DLQ retention 6 days: at a 5-minute cap H ≈ 3.5 days leaves 2.5; at 15 minutes H ≈ 10.4 days fails.
	r := queue.Retention{
		Visibility: 5 * time.Minute, SourceRetention: 14 * day, DLQRetention: 6 * day, MaxReceiveCount: 1000,
		RedriveTarget: arn, DLQARN: arn,
	}
	cfg := &config.Config{BackoffCap: 5 * time.Minute, AWSBackoffCap: 15 * time.Minute, S3LifecycleDays: 45}
	rep, err := evaluateRetention(cfg, r)
	if err != nil || rep.Horizon != passingReport.Horizon {
		t.Errorf("at a 5-minute BACKOFF_CAP: %+v, %v", rep, err)
	}
	cfg.BackoffCap, cfg.AWSBackoffCap = 15*time.Minute, 5*time.Minute
	_, err = evaluateRetention(cfg, r)
	var re *retentionError
	if !errors.As(err, &re) || !slices.Equal(re.report.Failed, []queue.Check{queue.CheckDLQRetention}) {
		t.Errorf("at a 15-minute BACKOFF_CAP: %v", err)
	}
	// S3_LIFECYCLE_DAYS: DLQ retention + 2 days passes, one day less fails.
	cfg.BackoffCap = 5 * time.Minute
	for days, fail := range map[int]bool{8: false, 7: true} {
		cfg.S3LifecycleDays = days
		_, err := evaluateRetention(cfg, r)
		if (err != nil) != fail {
			t.Errorf("S3_LIFECYCLE_DAYS %d: %v", days, err)
		}
	}
}

// TestCheckConfigSignal checks that a signal during --check-config isn't reported as an AWS failure.
func TestCheckConfigSignal(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	var stdout, stderr syncBuffer
	e := env{stdout: &stdout, stderr: &stderr, source: validSource(nil), open: func(
		ctx context.Context, _ *config.Config, _ func(queue.Op, error),
	) (backend, error) {
		cancel()
		return backend{}, &errOpen{stage: "queue_attributes", err: ctx.Err()}
	}}
	if code := run(ctx, []string{"--check-config"}, e); code != exitError {
		t.Errorf("exit code = %d, want %d", code, exitError)
	}
	logs := stderr.String()
	if !strings.Contains(logs, `"msg":"stopped before the checks finished"`) || strings.Contains(logs, "ERROR") {
		t.Errorf("logs = %s", logs)
	}
	if stdout.String() != "" {
		t.Errorf("stdout = %q", stdout.String())
	}
}
