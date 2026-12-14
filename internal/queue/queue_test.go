// SPDX-License-Identifier: MIT

package queue_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/aws/smithy-go"

	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

const (
	queueURL = "https://sqs.eu-west-1.amazonaws.com/123456789012/inbound"
	dlqURL   = "https://sqs.eu-west-1.amazonaws.com/123456789012/inbound-dlq"
)

// change is one ChangeMessageVisibility call: which handle, how long, and when.
type change struct {
	handle string
	secs   int32
	at     time.Time
}

// fakeAPI is an in-memory SQS. Each hook may be nil: receive then blocks for a long poll and returns nothing,
// and the others succeed. Like the SDK, it sends nothing, and records nothing, on a context that has ended.
type fakeAPI struct {
	attrs    map[string]string
	attrsErr error
	receive  func(ctx context.Context, n int) ([]types.Message, error)
	change   func(c change) error
	// latency, when set, delays each visibility change: SQS applies it after the delay, in applied, even
	// when the caller stops waiting.
	latency func(c change) time.Duration
	applied []change
	// hang reports whether a visibility change gets no answer: it then fails only when its context ends.
	hang func(c change) bool

	mu       sync.Mutex
	receives []*sqs.ReceiveMessageInput
	changes  []change
	deletes  []*sqs.DeleteMessageInput
	sends    []*sqs.SendMessageInput
	attrsIn  []*sqs.GetQueueAttributesInput
	sendErr  error
	delErr   error
	received int
}

var _ queue.API = (*fakeAPI)(nil)

func (f *fakeAPI) ReceiveMessage(
	ctx context.Context, in *sqs.ReceiveMessageInput, _ ...func(*sqs.Options),
) (*sqs.ReceiveMessageOutput, error) {
	f.mu.Lock()
	f.receives = append(f.receives, in)
	n := f.received
	f.received++
	f.mu.Unlock()
	if in.WaitTimeSeconds < 0 || in.WaitTimeSeconds > 20 {
		return nil, apiError("InvalidParameterValue") // as SQS answers a wait outside 0 to 20 s
	}
	if f.receive == nil {
		return longPoll(ctx)
	}
	msgs, err := f.receive(ctx, n)
	if err != nil {
		return nil, err
	}
	return &sqs.ReceiveMessageOutput{Messages: msgs}, nil
}

// longPoll waits like an empty 20-second receive.
func longPoll(ctx context.Context) (*sqs.ReceiveMessageOutput, error) {
	select {
	case <-time.After(20 * time.Second):
		return &sqs.ReceiveMessageOutput{}, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("long poll: %w", ctx.Err())
	}
}

func (f *fakeAPI) ChangeMessageVisibility(
	ctx context.Context, in *sqs.ChangeMessageVisibilityInput, _ ...func(*sqs.Options),
) (*sqs.ChangeMessageVisibilityOutput, error) {
	if aws.ToString(in.QueueUrl) != queueURL {
		return nil, errors.New("wrong queue")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("change not sent: %w", err)
	}
	c := change{aws.ToString(in.ReceiptHandle), in.VisibilityTimeout, time.Now()}
	f.mu.Lock()
	f.changes = append(f.changes, c)
	f.mu.Unlock()
	if f.latency != nil {
		// Like a real request: SQS applies it after the latency whatever the client does, and the client
		// stops waiting for the answer when its context ends.
		d := f.latency(c)
		applied := make(chan struct{})
		go func() {
			defer close(applied)
			time.Sleep(d)
			f.mu.Lock()
			f.applied = append(f.applied, c)
			f.mu.Unlock()
		}()
		select {
		case <-applied:
		case <-ctx.Done():
			return nil, fmt.Errorf("answer abandoned: %w", ctx.Err())
		}
	}
	if f.hang != nil && f.hang(c) {
		<-ctx.Done()
		return nil, fmt.Errorf("change unanswered: %w", ctx.Err())
	}
	if f.change != nil {
		if err := f.change(c); err != nil {
			return nil, err
		}
	}
	return &sqs.ChangeMessageVisibilityOutput{}, nil
}

func (f *fakeAPI) DeleteMessage(
	ctx context.Context, in *sqs.DeleteMessageInput, _ ...func(*sqs.Options),
) (*sqs.DeleteMessageOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("delete not sent: %w", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes = append(f.deletes, in)
	return &sqs.DeleteMessageOutput{}, f.delErr
}

func (f *fakeAPI) SendMessage(
	ctx context.Context, in *sqs.SendMessageInput, _ ...func(*sqs.Options),
) (*sqs.SendMessageOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("send not sent: %w", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends = append(f.sends, in)
	return &sqs.SendMessageOutput{}, f.sendErr
}

func (f *fakeAPI) GetQueueAttributes(
	_ context.Context, in *sqs.GetQueueAttributesInput, _ ...func(*sqs.Options),
) (*sqs.GetQueueAttributesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attrsIn = append(f.attrsIn, in)
	if f.attrsErr != nil {
		return nil, f.attrsErr
	}
	return &sqs.GetQueueAttributesOutput{Attributes: f.attrs}, nil
}

func (f *fakeAPI) changeLog() []change {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.changes)
}

func (f *fakeAPI) changesFor(handle string) []change {
	var out []change
	for _, c := range f.changeLog() {
		if c.handle == handle {
			out = append(out, c)
		}
	}
	return out
}

func options() queue.Options {
	return queue.Options{
		QueueURL: queueURL, DLQURL: dlqURL, Concurrency: 1, MaxMessages: 1,
		BackoffCap: 15 * time.Minute, AWSBackoffCap: time.Minute,
	}
}

// open opens a queue whose visibility timeout is v on f.
func open(t *testing.T, f *fakeAPI, v time.Duration, edit func(*queue.Options)) *queue.Queue {
	t.Helper()
	if f.attrs == nil {
		f.attrs = map[string]string{"VisibilityTimeout": strconv.Itoa(int(v / time.Second))}
	}
	o := options()
	if edit != nil {
		edit(&o)
	}
	q, err := queue.Open(t.Context(), f, o)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// msg is a received SQS message with receive count n.
func msg(handle string, n int) types.Message {
	return types.Message{
		MessageId: aws.String("id-" + handle), ReceiptHandle: aws.String(handle), Body: aws.String("body-" + handle),
		Attributes: map[string]string{"ApproximateReceiveCount": strconv.Itoa(n), "SentTimestamp": "946684800000"},
	}
}

// apiError is an SQS error as the SDK reports it.
func apiError(code string) error { return &smithy.GenericAPIError{Code: code, Message: "m"} }

func TestOpen(t *testing.T) {
	t.Parallel()
	f := &fakeAPI{}
	before := time.Now()
	q := open(t, f, 5*time.Minute, nil)
	if q.Visibility() != 5*time.Minute {
		t.Errorf("Visibility = %v", q.Visibility())
	}
	if q.Alive().Before(before) {
		t.Errorf("Alive = %v, before Open at %v", q.Alive(), before)
	}
	in := f.attrsIn[0]
	if aws.ToString(in.QueueUrl) != queueURL || !slices.Equal(in.AttributeNames, []types.QueueAttributeName{"VisibilityTimeout"}) {
		t.Errorf("GetQueueAttributes %+v", in)
	}
}

func TestOpenRejects(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(*queue.Options){
		"no queue":            func(o *queue.Options) { o.QueueURL = "" },
		"no DLQ":              func(o *queue.Options) { o.DLQURL = "" },
		"no workers":          func(o *queue.Options) { o.Concurrency = 0 },
		"no batch":            func(o *queue.Options) { o.MaxMessages = 0 },
		"batch over 10":       func(o *queue.Options) { o.MaxMessages = 11 },
		"backoff cap too low": func(o *queue.Options) { o.BackoffCap = time.Second - 1 },
		"aws cap too low":     func(o *queue.Options) { o.AWSBackoffCap = time.Second - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := options()
			edit(&o)
			f := &fakeAPI{}
			if _, err := queue.Open(t.Context(), f, o); !errors.Is(err, queue.ErrOptions) || len(f.attrsIn) != 0 {
				t.Errorf("Open = %v after %d calls; want ErrOptions and no call", err, len(f.attrsIn))
			}
		})
	}
	for name, attrs := range map[string]map[string]string{
		"missing":   {},
		"garbage":   {"VisibilityTimeout": "30s"},
		"too short": {"VisibilityTimeout": "9"},
		"too long":  {"VisibilityTimeout": "43201"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := queue.Open(t.Context(), &fakeAPI{attrs: attrs}, options()); !errors.Is(err, queue.ErrVisibility) {
				t.Errorf("Open = %v; want ErrVisibility", err)
			}
		})
	}
	t.Run("bounds accepted", func(t *testing.T) {
		t.Parallel()
		for _, v := range []string{"10", "43200"} {
			if _, err := queue.Open(t.Context(), &fakeAPI{attrs: map[string]string{"VisibilityTimeout": v}}, options()); err != nil {
				t.Errorf("visibility %s: %v", v, err)
			}
		}
	})
	t.Run("API error", func(t *testing.T) {
		t.Parallel()
		cause := apiError("AccessDenied")
		if _, err := queue.Open(t.Context(), &fakeAPI{attrsErr: cause}, options()); !errors.Is(err, cause) {
			t.Errorf("Open = %v; want the API error in the chain", err)
		}
	})
}

func TestBackoff(t *testing.T) {
	t.Parallel()
	const tries = 400
	for _, tc := range []struct {
		n        int
		limit    time.Duration
		ceilings time.Duration
	}{
		{1, 15 * time.Minute, time.Second},
		{2, 15 * time.Minute, 2 * time.Second},
		{4, 15 * time.Minute, 8 * time.Second},
		{11, 15 * time.Minute, 15 * time.Minute}, // 1024 s is past the cap
		{41, 3 * time.Second, 3 * time.Second},   // past the shift guard
		{0, 3 * time.Second, 3 * time.Second},    // no receive count: the whole range
		{-1, 3 * time.Second, 3 * time.Second},
		{1, 1500 * time.Millisecond, time.Second},
	} {
		seen := map[time.Duration]bool{}
		for range tries {
			d := queue.Backoff(tc.n, tc.limit)
			if d < 0 || d > tc.ceilings || d%time.Second != 0 {
				t.Fatalf("Backoff(%d, %v) = %v; want whole seconds in [0, %v]", tc.n, tc.limit, d, tc.ceilings)
			}
			seen[d] = true
		}
		// Full jitter: both ends of a small range turn up.
		if tc.ceilings <= 8*time.Second && (!seen[0] || !seen[tc.ceilings.Truncate(time.Second)]) {
			t.Errorf("Backoff(%d, %v) never hit both ends in %d tries: %v", tc.n, tc.limit, tries, slices.Sorted(maps.Keys(seen)))
		}
	}
}

func TestMessageFields(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		redrive := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
		in := []types.Message{
			{
				MessageId: aws.String("m1"), ReceiptHandle: aws.String("h1"), Body: aws.String("{}"),
				Attributes: map[string]string{"ApproximateReceiveCount": "3", "SentTimestamp": "946684799123"},
				MessageAttributes: map[string]types.MessageAttributeValue{
					queue.AttrRedriveBy: {DataType: aws.String("String"), StringValue: aws.String(redrive.Format(time.RFC3339))},
				},
			},
			{
				ReceiptHandle: aws.String("h2"), Body: aws.String("b2"), Attributes: map[string]string{"ApproximateReceiveCount": "x", "SentTimestamp": "-5"},
				MessageAttributes: map[string]types.MessageAttributeValue{
					queue.AttrRedriveBy: {DataType: aws.String("Number"), StringValue: aws.String(redrive.Format(time.RFC3339))},
				},
			},
			{
				ReceiptHandle: aws.String("h3"), Body: aws.String("b3"), Attributes: map[string]string{"ApproximateReceiveCount": "0"},
				MessageAttributes: map[string]types.MessageAttributeValue{
					queue.AttrRedriveBy: {DataType: aws.String("String"), StringValue: aws.String("tomorrow")},
				},
			},
			{
				ReceiptHandle: aws.String("h4"), Body: aws.String("b4"),
				Attributes: map[string]string{"ApproximateReceiveCount": "-2", "SentTimestamp": "0"},
			},
			{MessageId: aws.String("no handle")},
		}
		var reported []error
		var mu sync.Mutex
		f := &fakeAPI{receive: once(in)}
		q := open(t, f, time.Minute, func(o *queue.Options) {
			o.MaxMessages, o.Concurrency = 4, 4
			o.OnError = func(op queue.Op, err error) {
				mu.Lock()
				defer mu.Unlock()
				if op != queue.OpReceive {
					t.Errorf("OnError op %v", op)
				}
				reported = append(reported, err)
			}
		})
		got := map[string]queue.Message{}
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), func(_ context.Context, m *queue.Message) {
			mu.Lock()
			defer mu.Unlock()
			got[m.Body+"|"+m.ID] = *m
		})
		synctest.Wait()
		cancel()
		synctest.Wait()
		m1, m2, m3, m4 := got["{}|m1"], got["b2|"], got["b3|"], got["b4|"]
		if m1.ReceiveCount != 3 || !m1.SentAt.Equal(time.UnixMilli(946684799123)) || !m1.RedriveBy.Equal(redrive) {
			t.Errorf("m1 = %+v", m1)
		}
		if len(got) != 4 {
			t.Fatalf("handled %v; want m1, b2, b3 and b4", slices.Sorted(maps.Keys(got)))
		}
		for _, m := range []queue.Message{m2, m3, m4} {
			if m.ReceiveCount != 0 || !m.SentAt.IsZero() || !m.RedriveBy.IsZero() {
				t.Errorf("unusable attributes parsed: %+v", m)
			}
		}
		if len(reported) != 1 || !errors.Is(reported[0], queue.ErrNoHandle) {
			t.Errorf("reported %v; want one ErrNoHandle", reported)
		}
	})
}

// once returns batch from the first receive, then long-polls empty.
func once(batch []types.Message) func(context.Context, int) ([]types.Message, error) {
	return func(ctx context.Context, n int) ([]types.Message, error) {
		if n == 0 {
			return batch, nil
		}
		out, err := longPoll(ctx)
		if err != nil {
			return nil, err
		}
		return out.Messages, nil
	}
}
