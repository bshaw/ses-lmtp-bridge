// SPDX-License-Identifier: MIT

// Package queue talks to the source queue and the dead-letter queue (design §3.1, §3.9): the long-poll loop and
// its worker pool, the visibility heartbeat, backoff, deletion and the DLQ send. It holds no delivery policy;
// internal/bridge decides what to call and when, and owns the ordering (invariant 2).
//
// Errors from this package, returned or passed to Options.OnError, wrap SDK errors, whose text can carry queue
// URLs, receipt handles and server messages. Log only what awsclient extracts from them (Classify, Code,
// Status), never the error itself (design §5.2). A Message prints only its ID, receive count and sent time.
package queue

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

// API is the part of *sqs.Client the queue uses.
type API interface {
	ReceiveMessage(
		ctx context.Context, in *sqs.ReceiveMessageInput, optFns ...func(*sqs.Options),
	) (*sqs.ReceiveMessageOutput, error)
	ChangeMessageVisibility(
		ctx context.Context, in *sqs.ChangeMessageVisibilityInput, optFns ...func(*sqs.Options),
	) (*sqs.ChangeMessageVisibilityOutput, error)
	DeleteMessage(
		ctx context.Context, in *sqs.DeleteMessageInput, optFns ...func(*sqs.Options),
	) (*sqs.DeleteMessageOutput, error)
	SendMessage(
		ctx context.Context, in *sqs.SendMessageInput, optFns ...func(*sqs.Options),
	) (*sqs.SendMessageOutput, error)
	GetQueueAttributes(
		ctx context.Context, in *sqs.GetQueueAttributesInput, optFns ...func(*sqs.Options),
	) (*sqs.GetQueueAttributesOutput, error)
}

var _ API = (*sqs.Client)(nil)

const (
	// longPoll is the longest ReceiveMessage wait, the SQS maximum. The wait is cut to V/3 when that's
	// shorter, so a message arriving late in a poll still leaves its first extension the usual V/3 to retry.
	longPoll = 20 * time.Second
	// MinVisibility is the shortest queue visibility timeout Open accepts: the heartbeat runs every third
	// of it, and anything shorter leaves no time to retry a failed extension.
	MinVisibility = 10 * time.Second
	// maxHold is how long SQS lets a receive keep a message hidden, counted from that receive (design §3.1).
	maxHold = 12 * time.Hour
	// holdMargin is kept back from maxHold, for the clock difference between the bridge and SQS.
	holdMargin = time.Minute
	// releaseTimeout bounds giving back, at shutdown, messages that were received but never started.
	releaseTimeout = 5 * time.Second
	// heartbeatEvery is the longest gap between extensions, whatever the visibility timeout: successful
	// extensions keep /healthz passing while every worker is busy (design §7), so they must come well inside
	// LIVENESS_WINDOW, which is at least a minute.
	heartbeatEvery = 30 * time.Second
)

// Attribute names on DLQ messages (design §3.9).
const (
	AttrReason        = "bridge_reason"
	AttrSESMessageID  = "bridge_ses_message_id"
	AttrFailedIndices = "bridge_failed_indices"
	AttrRedriveBy     = "bridge_redrive_by"
)

var (
	// ErrOptions is an invalid Options value.
	ErrOptions = errors.New("queue: invalid options")
	// ErrVisibility is a source queue whose visibility timeout is missing, unreadable or below MinVisibility.
	ErrVisibility = errors.New("queue: the source queue's visibility timeout is missing or below the minimum")
	// ErrLost is the cause of a handler's context when the heartbeat can no longer keep its message hidden:
	// the receipt handle is invalid, or extensions kept failing until the visibility timeout nearly ran
	// out. The bridge must abort before the final "." (design §9 case 36).
	ErrLost = errors.New("queue: the message's visibility can no longer be extended")
	// ErrHoldLimit is the cause of a handler's context when the message nears the 12 hours SQS lets one
	// receive keep it hidden (design §3.1). Like ErrLost, it means abort before "." and release.
	ErrHoldLimit = errors.New("queue: the message reached the visibility limit for one receive")
	// ErrReason is a DLQ entry without a reason.
	ErrReason = errors.New("queue: a DLQ entry needs a reason")
)

// Op names an SQS operation in errors reported through Options.OnError.
type Op string

// Operations reported through Options.OnError.
const (
	OpReceive   Op = "ReceiveMessage"
	OpHeartbeat Op = "ChangeMessageVisibility"
	OpRelease   Op = "ReleaseMessage" // a visibility change that gives back a message never started
)

// Options configures Open.
type Options struct {
	QueueURL, DLQURL string
	// Concurrency is the number of workers; MaxMessages the batch size of one receive (design §4).
	Concurrency, MaxMessages int
	// BackoffCap caps Release's backoff; AWSBackoffCap the poll loop's backoff after a failed receive.
	BackoffCap, AWSBackoffCap time.Duration
	// OnError reports errors the queue handles itself: failed receives, heartbeats and releases at
	// shutdown. Errors from SDK calls can carry URLs and server text; log only what awsclient extracts
	// from them (design §5.2). It may be called from several goroutines at once. Nil ignores them.
	OnError func(Op, error)
}

// Queue is the source queue and its DLQ.
type Queue struct {
	api        API
	opts       Options
	visibility time.Duration
	batch      int32        // MaxMessages
	wait       int32        // ReceiveMessage's WaitTimeSeconds: min(longPoll, V/3)
	alive      atomic.Int64 // UnixNano of the last successful receive or heartbeat
}

// Open checks opts and reads the source queue's visibility timeout, which the heartbeat keeps extending
// (design §3.1: it's read, not configured).
func Open(ctx context.Context, api API, opts Options) (*Queue, error) {
	if opts.QueueURL == "" || opts.DLQURL == "" || opts.Concurrency < 1 || opts.MaxMessages < 1 ||
		opts.MaxMessages > 10 || opts.BackoffCap < time.Second || opts.AWSBackoffCap < time.Second {
		return nil, ErrOptions
	}
	out, err := api.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
		QueueUrl:       &opts.QueueURL,
		AttributeNames: []types.QueueAttributeName{types.QueueAttributeNameVisibilityTimeout},
	})
	if err != nil {
		return nil, fmt.Errorf("queue: GetQueueAttributes: %w", err)
	}
	secs, err := strconv.Atoi(out.Attributes[string(types.QueueAttributeNameVisibilityTimeout)])
	v := time.Duration(secs) * time.Second
	if err != nil || v < MinVisibility || v > maxHold {
		return nil, ErrVisibility
	}
	q := &Queue{
		api: api, opts: opts, visibility: v, batch: int32(opts.MaxMessages),
		wait: int32(min(longPoll, v/3) / time.Second),
	}
	q.markAlive(time.Now())
	return q, nil
}

// Visibility returns the source queue's visibility timeout.
func (q *Queue) Visibility() time.Duration { return q.visibility }

// Alive returns the time of the last successful ReceiveMessage or heartbeat. /healthz fails once it's older
// than LIVENESS_WINDOW (design §7). Heartbeats count, so a pool whose workers are all busy with long
// deliveries, which stops the loop from receiving, stays healthy while SQS still answers it.
func (q *Queue) Alive() time.Time { return time.Unix(0, q.alive.Load()) }

func (q *Queue) markAlive(t time.Time) {
	n := t.UnixNano()
	for {
		old := q.alive.Load()
		if old >= n || q.alive.CompareAndSwap(old, n) {
			return
		}
	}
}

func (q *Queue) report(op Op, err error) {
	if q.opts.OnError != nil {
		q.opts.OnError(op, err)
	}
}

// Message is a received message. Its methods may be called while the heartbeat runs.
type Message struct {
	// ID is SQS's message ID. Body is the message body, unparsed (design §2.1).
	ID, Body string
	// ReceiveCount is ApproximateReceiveCount, or 0 when SQS didn't send a usable one.
	ReceiveCount int
	// SentAt is SentTimestamp, or the zero time.
	SentAt time.Time
	// RedriveBy is the bridge_redrive_by attribute of a message the bridge sent to the DLQ and an operator
	// redrove, or the zero time (design §3.9).
	RedriveBy time.Time

	q      *Queue
	handle string
	// stopHeartbeat stops the heartbeat and waits for it, including the answer to an extension in flight; Run
	// sets it, and it's safe to call more than once.
	stopHeartbeat func()
	// cancelHeartbeat stops the heartbeat without waiting for an extension in flight.
	cancelHeartbeat func()
	// holdUntil is when this receive's 12-hour visibility limit ends, less holdMargin, counted from the
	// start of the ReceiveMessage call: SQS's receive can't be earlier.
	holdUntil time.Time
}

// String describes the message without its body, which holds addresses and headers (design §5.2).
func (m Message) String() string {
	return fmt.Sprintf("queue.Message{ID:%q ReceiveCount:%d SentAt:%s}", m.ID, m.ReceiveCount,
		m.SentAt.UTC().Format(time.RFC3339))
}

// GoString is String, for %#v.
func (m Message) GoString() string { return m.String() }

// Format writes String for every verb and flag, so no fmt verb can print the body.
func (m Message) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, m.String()) }

// MarshalText is String, so encoding/json, and slog's JSON handler for a Message inside a struct, never
// encode the body.
func (m Message) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// LogValue is String, so a logged Message never carries its body.
func (m Message) LogValue() slog.Value { return slog.StringValue(m.String()) }

// Delete stops the heartbeat, then deletes the message from the source queue. It doesn't wait for an
// extension in flight: one that lands afterwards is refused by SQS, and the heartbeat, already stopped, doesn't
// report it. If the delete fails, the heartbeat stays stopped and the handler's context isn't cancelled: the
// message reappears once its current visibility timeout ends, or that of an extension in flight, and its
// redelivery is handled by the idempotency rules of design §3.4.
func (m *Message) Delete(ctx context.Context) error {
	m.cancelHeartbeat()
	_, err := m.q.api.DeleteMessage(ctx, &sqs.DeleteMessageInput{QueueUrl: &m.q.opts.QueueURL, ReceiptHandle: &m.handle})
	if err != nil {
		return fmt.Errorf("queue: DeleteMessage: %w", err)
	}
	return nil
}

// Release makes the message visible again after Backoff(ReceiveCount, BackoffCap), for a temporary failure
// (design §3.1). The delay is cut short to stay inside this receive's visibility limit, which SQS would
// otherwise refuse.
//
// It stops the heartbeat first and waits for any extension in flight to be answered, so none can land after
// it and hide the message for the whole visibility timeout instead.
func (m *Message) Release(ctx context.Context) error {
	m.stopHeartbeat()
	d := min(Backoff(m.ReceiveCount, m.q.opts.BackoffCap), max(time.Until(m.holdUntil), 0))
	return m.setVisibility(ctx, d)
}

func (m *Message) setVisibility(ctx context.Context, d time.Duration) error {
	_, err := m.q.api.ChangeMessageVisibility(ctx, &sqs.ChangeMessageVisibilityInput{
		QueueUrl: &m.q.opts.QueueURL, ReceiptHandle: &m.handle, VisibilityTimeout: seconds(d),
	})
	if err != nil {
		return fmt.Errorf("queue: ChangeMessageVisibility: %w", err)
	}
	return nil
}

// seconds converts d to whole seconds within SQS's visibility range, 0 to 12 hours.
func seconds(d time.Duration) int32 {
	s := int64(d / time.Second)
	switch {
	case s <= 0:
		return 0
	case s >= int64(maxHold/time.Second):
		return int32(maxHold / time.Second)
	}
	return int32(s)
}

// DLQEntry describes a permanent failure (design §3.9).
type DLQEntry struct {
	// Reason is the DLQ reason code: for a remainder, the first failure's. Required.
	Reason string
	// SESMessageID is mail.messageId; empty when the body didn't parse.
	SESMessageID string
	// FailedIndices are the failed recipient indices, never addresses.
	FailedIndices []int
	// RedriveBy is the time a redrive must start by (design §3.10); zero when it can't be computed.
	RedriveBy time.Time
}

// SendToDLQ sends the message's original body to the DLQ with e as message attributes. Empty fields are left
// out: SQS doesn't accept empty attribute values. The bridge deletes the message afterwards, and only after a
// successful send (invariant 2).
func (m *Message) SendToDLQ(ctx context.Context, e DLQEntry) error {
	if e.Reason == "" {
		return ErrReason
	}
	attrs := map[string]types.MessageAttributeValue{AttrReason: str(e.Reason)}
	if e.SESMessageID != "" {
		attrs[AttrSESMessageID] = str(e.SESMessageID)
	}
	if len(e.FailedIndices) > 0 {
		idx := slices.Sorted(slices.Values(e.FailedIndices))
		parts := make([]string, len(idx))
		for i, n := range idx {
			parts[i] = strconv.Itoa(n)
		}
		attrs[AttrFailedIndices] = str(strings.Join(parts, ","))
	}
	if !e.RedriveBy.IsZero() {
		attrs[AttrRedriveBy] = str(e.RedriveBy.UTC().Format(time.RFC3339))
	}
	_, err := m.q.api.SendMessage(ctx, &sqs.SendMessageInput{
		QueueUrl: &m.q.opts.DLQURL, MessageBody: &m.Body, MessageAttributes: attrs,
	})
	if err != nil {
		return fmt.Errorf("queue: SendMessage: %w", err)
	}
	return nil
}

func str(s string) types.MessageAttributeValue {
	return types.MessageAttributeValue{DataType: aws.String("String"), StringValue: aws.String(s)}
}

// newMessage converts a received message; ok is false when it has no receipt handle, so nothing can be done
// with it.
func (q *Queue) newMessage(in *types.Message, received time.Time) (*Message, bool) {
	handle := aws.ToString(in.ReceiptHandle)
	if handle == "" {
		return nil, false
	}
	m := &Message{
		ID: aws.ToString(in.MessageId), Body: aws.ToString(in.Body),
		q: q, handle: handle, holdUntil: received.Add(maxHold - holdMargin), stopHeartbeat: func() {}, cancelHeartbeat: func() {},
	}
	if n, err := strconv.Atoi(in.Attributes[string(types.MessageSystemAttributeNameApproximateReceiveCount)]); err == nil && n > 0 {
		m.ReceiveCount = n
	}
	if ms, err := strconv.ParseInt(in.Attributes[string(types.MessageSystemAttributeNameSentTimestamp)], 10, 64); err == nil && ms > 0 {
		m.SentAt = time.UnixMilli(ms)
	}
	if a, ok := in.MessageAttributes[AttrRedriveBy]; ok && aws.ToString(a.DataType) == "String" {
		if t, err := time.Parse(time.RFC3339, aws.ToString(a.StringValue)); err == nil {
			m.RedriveBy = t
		}
	}
	return m, true
}
