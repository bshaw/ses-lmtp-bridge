// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

// classNoHandle labels the receives that returned a message without a receipt handle (queue.ErrNoHandle).
const classNoHandle = "no_receipt_handle"

// mainMetrics are the poll loop's metrics (design §7); the bridge registers its own.
type mainMetrics struct {
	pollErrors       *obs.Counter
	alive            *obs.Gauge
	retentionWarning *obs.Gauge
}

func newMainMetrics(reg *obs.Registry) *mainMetrics {
	warnings := []string{}
	for _, w := range queue.Warnings() {
		warnings = append(warnings, string(w))
	}
	classes := []string{classNoHandle}
	for c := awsclient.ClassOther; c <= awsclient.ClassNetwork; c++ {
		classes = append(classes, c.String())
	}
	return &mainMetrics{
		pollErrors: reg.Counter("seslmtp_sqs_poll_errors_total",
			"Failed SQS calls of the poll loop (receives, visibility extensions, releases at shutdown) by "+
				"operation and error class.",
			obs.Label{Name: "op", Values: []string{string(queue.OpReceive), string(queue.OpHeartbeat), string(queue.OpRelease)}},
			obs.Label{Name: "class", Values: classes}),
		alive: reg.Gauge("seslmtp_last_alive_timestamp_seconds",
			"Unix time of the last successful ReceiveMessage or visibility extension; /healthz fails once it's "+
				"older than LIVENESS_WINDOW."),
		retentionWarning: reg.Gauge("seslmtp_retention_warning",
			"1 when a queue retention check of design section 3.10 warned at start-up, by check.",
			obs.Label{Name: "check", Values: warnings}),
	}
}

// pollError counts and logs an error the queue handled itself. Only the class, code and status of an AWS
// error are logged (design §5.2). Credential, permission, TLS policy and clock errors are logged at error
// level: they don't go away by retrying, and eventually fail liveness (design §3.1).
func (m *mainMetrics) pollError(ctx context.Context, log *obs.Logger, op queue.Op, err error) {
	if errors.Is(err, queue.ErrNoHandle) {
		m.pollErrors.Inc(string(op), classNoHandle)
		log.Warn(ctx, "SQS returned a message without a receipt handle", obs.Token("op", string(op)))
		return
	}
	class := awsclient.Classify(err)
	m.pollErrors.Inc(string(op), class.String())
	attrs := append([]obs.Attr{obs.Token("op", string(op))}, awsAttrs(err)...)
	switch class {
	case awsclient.ClassAuth:
		log.Error(ctx, "AWS rejected the credentials or permissions", attrs...)
	case awsclient.ClassTLSPolicy:
		log.Error(ctx, "AWS connection refused by the post-quantum TLS policy", attrs...)
	case awsclient.ClassClockSkew:
		log.Error(ctx, "AWS rejected the request time; check the clock (NTP)", attrs...)
	case awsclient.ClassCanceled:
		log.Debug(ctx, "SQS call cancelled", attrs...)
	case awsclient.ClassOther, awsclient.ClassThrottle, awsclient.ClassServer, awsclient.ClassClient,
		awsclient.ClassNetwork:
		log.Warn(ctx, "SQS call failed", attrs...)
	}
}

// watchAlive copies alive into the gauge until ctx ends.
func (m *mainMetrics) watchAlive(ctx context.Context, alive func() time.Time) {
	t := time.NewTicker(aliveEvery)
	defer t.Stop()
	for {
		m.setAlive(alive())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *mainMetrics) setAlive(at time.Time) {
	if n := at.UnixNano(); n > 0 {
		m.alive.Set(float64(n) / 1e9)
	}
}
