// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"

	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

// retentionError is a start-up whose queues fail the retention checks of design §3.10.
type retentionError struct{ report queue.Report }

func (e *retentionError) Error() string { return "queue retention checks failed" }

// errVisibilityChanged is a visibility timeout that differs between the retention checks' read and the queue's
// own: H was computed for a timeout the heartbeat won't use.
var errVisibilityChanged = errors.New("the source queue's visibility timeout changed during start-up")

// evaluateRetention runs the checks of design §3.10 on what was read from the queues, with the configured
// BACKOFF_CAP and S3_LIFECYCLE_DAYS. A failed check is a *retentionError.
func evaluateRetention(cfg *config.Config, r queue.Retention) (queue.Report, error) {
	rep := r.Evaluate(cfg.BackoffCap, cfg.S3LifecycleDays)
	if len(rep.Failed) > 0 {
		return rep, &retentionError{report: rep}
	}
	return rep, nil
}

// logHorizon logs H and the lifecycle minimum, when they could be computed.
func logHorizon(ctx context.Context, log *obs.Logger, rep queue.Report) {
	if rep.Horizon > 0 {
		log.Info(ctx, "queue retention checked", obs.Duration("horizon", rep.Horizon),
			obs.Duration("minimum_lifecycle", rep.Minimum))
	}
}

// logRetentionFailures logs each failed check with a fixed message that says what to change.
func logRetentionFailures(ctx context.Context, log *obs.Logger, rep queue.Report) {
	logHorizon(ctx, log, rep)
	for _, c := range rep.Failed {
		attr := obs.Token("check", string(c))
		switch c {
		case queue.CheckVisibility:
			log.Error(ctx, "the source queue's visibility timeout must be 10s to 12h", attr)
		case queue.CheckRedrivePolicy:
			log.Error(ctx, "the source queue has no redrive policy the bridge can read", attr)
		case queue.CheckRedriveTarget:
			log.Error(ctx, "the source queue's redrive policy doesn't target the DLQ_URL queue", attr)
		case queue.CheckSourceRetention:
			log.Error(ctx, "the source queue's retention is shorter than the retry horizon", attr,
				obs.Duration("horizon", rep.Horizon))
		case queue.CheckDLQRetention:
			log.Error(ctx, "the DLQ's retention must exceed the retry horizon by 2 days", attr,
				obs.Duration("horizon", rep.Horizon))
		case queue.CheckLifecycle:
			log.Error(ctx, "S3_LIFECYCLE_DAYS must be at least the DLQ's retention plus 2 days", attr)
		}
	}
}

// reportRetention logs the outcome of checks that passed, with a warning for each check that only warns, and
// sets the warning gauge when there is one.
func reportRetention(ctx context.Context, log *obs.Logger, rep queue.Report, warned *obs.Gauge) {
	logHorizon(ctx, log, rep)
	for _, c := range rep.Warned {
		attr := obs.Token("check", string(c))
		switch c {
		case queue.WarnLifecycleMinimum:
			log.Warn(ctx, "S3_LIFECYCLE_DAYS is below the minimum that covers a redrive", attr,
				obs.Duration("minimum_lifecycle", rep.Minimum))
		case queue.WarnDLQRetentionMaximum:
			log.Warn(ctx, "the DLQ's retention is below the 14-day maximum", attr)
		}
		if warned != nil {
			warned.Set(1, string(c))
		}
	}
}
