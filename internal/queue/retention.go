// SPDX-License-Identifier: MIT

package queue

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

const (
	// RetentionMargin is the time an automatically moved DLQ message, and an object after its message, must
	// always leave to notice and redrive (design §3.10).
	RetentionMargin = 48 * time.Hour
	// maxRetention is SQS's longest message retention period.
	maxRetention = 14 * 24 * time.Hour
)

// ErrAttributes is a queue attribute that SQS returned in a form the bridge can't read.
var ErrAttributes = errors.New("queue: unreadable queue attributes")

// Which queue an AttributesError is about.
const (
	SourceQueue     = "source"
	DeadLetterQueue = "dlq"
)

// AttributesError is a failed GetQueueAttributes call. Queue is SourceQueue or DeadLetterQueue, a token safe
// to log; the wrapped SDK error isn't (see the package comment), so Error leaves it out and Unwrap keeps it.
type AttributesError struct {
	Queue string
	Err   error
}

func (e *AttributesError) Error() string {
	return "queue: GetQueueAttributes on the " + e.Queue + " queue failed"
}

func (e *AttributesError) Unwrap() error { return e.Err }

// Retention is what the start-up checks of design §3.10 read from the source queue and its DLQ.
type Retention struct {
	// Visibility is the source queue's visibility timeout.
	Visibility time.Duration
	// SourceRetention and DLQRetention are the queues' message retention periods.
	SourceRetention, DLQRetention time.Duration
	// MaxReceiveCount is the source queue's redrive policy's maxReceiveCount; 0 when the queue has no redrive
	// policy, or one the bridge can't read.
	MaxReceiveCount int
	// RedriveTarget is the redrive policy's deadLetterTargetArn; DLQARN is the DLQ's QueueArn. They're
	// compared, never logged: an ARN names the account and queue (design §5.2).
	RedriveTarget, DLQARN string
}

// ReadRetention reads the attributes of both queues that the start-up checks need. It needs
// sqs:GetQueueAttributes on both (design §4).
func ReadRetention(ctx context.Context, api API, queueURL, dlqURL string) (Retention, error) {
	src, err := attributes(ctx, api, SourceQueue, queueURL, types.QueueAttributeNameVisibilityTimeout,
		types.QueueAttributeNameMessageRetentionPeriod, types.QueueAttributeNameRedrivePolicy)
	if err != nil {
		return Retention{}, err
	}
	dlq, err := attributes(ctx, api, DeadLetterQueue, dlqURL, types.QueueAttributeNameQueueArn,
		types.QueueAttributeNameMessageRetentionPeriod)
	if err != nil {
		return Retention{}, err
	}
	var r Retention
	var ok1, ok2, ok3 bool
	r.Visibility, ok1 = secondsAttr(src, types.QueueAttributeNameVisibilityTimeout)
	r.SourceRetention, ok2 = secondsAttr(src, types.QueueAttributeNameMessageRetentionPeriod)
	r.DLQRetention, ok3 = secondsAttr(dlq, types.QueueAttributeNameMessageRetentionPeriod)
	r.DLQARN = dlq[string(types.QueueAttributeNameQueueArn)]
	if !ok1 || !ok2 || !ok3 || r.DLQARN == "" {
		return Retention{}, ErrAttributes
	}
	r.RedriveTarget, r.MaxReceiveCount = redrivePolicy(src[string(types.QueueAttributeNameRedrivePolicy)])
	return r, nil
}

func attributes(
	ctx context.Context, api API, which, url string, names ...types.QueueAttributeName,
) (map[string]string, error) {
	out, err := api.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{QueueUrl: &url, AttributeNames: names})
	if err != nil {
		return nil, &AttributesError{Queue: which, Err: err}
	}
	return out.Attributes, nil
}

// secondsAttr reads a whole number of seconds, at least zero.
func secondsAttr(attrs map[string]string, name types.QueueAttributeName) (time.Duration, bool) {
	s, err := strconv.ParseInt(attrs[string(name)], 10, 32)
	if err != nil || s < 0 {
		return 0, false
	}
	return time.Duration(s) * time.Second, true
}

// redrivePolicy returns the policy's target ARN and maxReceiveCount, or zero values when it's missing or
// unreadable. SQS's API reference writes maxReceiveCount as a string, and a number is accepted too. Only the
// console guide states an upper limit (1,000), so none is enforced here: a larger count only makes H longer.
func redrivePolicy(s string) (string, int) {
	var p struct {
		Target string          `json:"deadLetterTargetArn"`
		Count  json.RawMessage `json:"maxReceiveCount"`
	}
	if s == "" || json.Unmarshal([]byte(s), &p) != nil || p.Target == "" {
		return "", 0
	}
	n, err := strconv.ParseInt(string(bytes.Trim(p.Count, `"`)), 10, 32)
	if err != nil || n < 1 {
		return "", 0
	}
	return p.Target, int(n)
}

// Check names a retention check of design §3.10 that fails start-up. Its string is a token, for logs.
type Check string

// Checks that fail start-up.
const (
	// CheckVisibility: the source queue's visibility timeout is below MinVisibility or above 12 hours.
	CheckVisibility Check = "visibility"
	// CheckRedrivePolicy: the source queue has no redrive policy, or one the bridge can't read.
	CheckRedrivePolicy Check = "redrive_policy"
	// CheckRedriveTarget: the redrive policy's target isn't the DLQ_URL queue.
	CheckRedriveTarget Check = "redrive_target"
	// CheckSourceRetention: the source queue's retention is below the retry horizon.
	CheckSourceRetention Check = "source_retention_below_horizon"
	// CheckDLQRetention: the DLQ's retention less the retry horizon is below RetentionMargin.
	CheckDLQRetention Check = "dlq_retention_below_horizon"
	// CheckLifecycle: S3_LIFECYCLE_DAYS is below the DLQ's retention plus RetentionMargin.
	CheckLifecycle Check = "lifecycle_below_dlq_retention"
)

// Warning names a retention check of design §3.10 that only warns. Its string is a token, for logs and
// metric labels.
type Warning string

// Checks that only warn.
const (
	// WarnLifecycleMinimum: S3_LIFECYCLE_DAYS is below the full minimum, which covers one redrive cycle.
	WarnLifecycleMinimum Warning = "lifecycle_below_minimum"
	// WarnDLQRetentionMaximum: the DLQ's retention is below SQS's 14-day maximum.
	WarnDLQRetentionMaximum Warning = "dlq_retention_below_maximum"
)

// Warnings lists every Warning, for declaring metric labels.
func Warnings() []Warning { return []Warning{WarnLifecycleMinimum, WarnDLQRetentionMaximum} }

// Report is the outcome of the retention checks.
type Report struct {
	// Horizon is the retry horizon H; Minimum the lifecycle the full invariant asks for. Both are zero when the
	// redrive policy or visibility timeout fails, since H can't be computed without them.
	Horizon, Minimum time.Duration
	// RedriveWindow is the lifecycle less H and RetentionMargin: bridge_redrive_by is mail.timestamp plus this
	// (design §3.10). It's zero when any check fails; a passing report's window is at least 2 days.
	RedriveWindow time.Duration
	// Failed are the checks that fail start-up; Warned those that only warn.
	Failed []Check
	Warned []Warning
}

// Evaluate runs the checks of design §3.10 for a backoff cap of backoffCap and a lifecycle of lifecycleDays.
func (r Retention) Evaluate(backoffCap time.Duration, lifecycleDays int) Report {
	var rep Report
	if r.Visibility < MinVisibility || r.Visibility > maxHold {
		rep.Failed = append(rep.Failed, CheckVisibility)
	}
	switch {
	case r.MaxReceiveCount < 1:
		rep.Failed = append(rep.Failed, CheckRedrivePolicy)
	case r.RedriveTarget != r.DLQARN:
		rep.Failed = append(rep.Failed, CheckRedriveTarget)
	}
	if len(rep.Failed) > 0 {
		return rep
	}
	lifecycle := time.Duration(lifecycleDays) * 24 * time.Hour
	rep.Horizon = Horizon(r.MaxReceiveCount, backoffCap, r.Visibility)
	rep.Minimum = addSat(r.SourceRetention+r.DLQRetention+RetentionMargin, rep.Horizon)
	if r.SourceRetention < rep.Horizon {
		rep.Failed = append(rep.Failed, CheckSourceRetention)
	}
	if r.DLQRetention-rep.Horizon < RetentionMargin {
		rep.Failed = append(rep.Failed, CheckDLQRetention)
	}
	if lifecycle < r.DLQRetention+RetentionMargin {
		rep.Failed = append(rep.Failed, CheckLifecycle)
	}
	if lifecycle < rep.Minimum {
		rep.Warned = append(rep.Warned, WarnLifecycleMinimum)
	}
	if r.DLQRetention < maxRetention {
		rep.Warned = append(rep.Warned, WarnDLQRetentionMaximum)
	}
	if len(rep.Failed) == 0 {
		// The checks bound H, so this can't overflow.
		rep.RedriveWindow = lifecycle - RetentionMargin - rep.Horizon
	}
	return rep
}

// Horizon returns the retry horizon H of design §3.10: the sum, over maxReceiveCount attempts, of the longer of
// that attempt's backoff ceiling and the visibility timeout. Past maxDoublings attempts every term is the same,
// so they're added at once; a sum past the largest time.Duration is that largest value.
func Horizon(maxReceiveCount int, backoffCap, visibility time.Duration) time.Duration {
	var h time.Duration
	n := 1
	for ; n <= min(maxReceiveCount, maxDoublings); n++ {
		h += max(ceiling(n, backoffCap), visibility)
	}
	rest := int64(maxReceiveCount - n + 1)
	if rest <= 0 {
		return h
	}
	each := max(backoffCap, visibility)
	if each > 0 && rest > (math.MaxInt64-int64(h))/int64(each) {
		return math.MaxInt64
	}
	return h + time.Duration(rest)*each
}

// addSat returns a + b for a, b ≥ 0, or the largest time.Duration when that overflows.
func addSat(a, b time.Duration) time.Duration {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}
