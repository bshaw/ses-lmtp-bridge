// SPDX-License-Identifier: MIT

//go:build integration

package queue_test

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/emulator"
)

type queues struct {
	e                        *emulator.Emulator
	c                        *sqs.Client
	src, dlq, srcARN, dlqARN string
	// extensions counts successful ChangeMessageVisibility calls made through the queue.
	extensions *atomic.Int32
}

// counting is the SQS client with successful visibility changes counted.
type counting struct {
	*sqs.Client
	n *atomic.Int32
}

func (c counting) ChangeMessageVisibility(
	ctx context.Context, in *sqs.ChangeMessageVisibilityInput, optFns ...func(*sqs.Options),
) (*sqs.ChangeMessageVisibilityOutput, error) {
	out, err := c.Client.ChangeMessageVisibility(ctx, in, optFns...)
	if err == nil {
		c.n.Add(1)
	}
	return out, err //nolint:wrapcheck // a transparent test wrapper
}

// emulatorQueues starts an emulator with a source queue (visibility v) whose redrive policy points at a DLQ.
// The client uses awsclient's PQ-only HTTP client with explicit settings, so tests can run in parallel.
func emulatorQueues(t *testing.T, v time.Duration) queues {
	t.Helper()
	e := emulator.Start(t)
	c := sqs.New(sqs.Options{
		Region: e.Region, BaseEndpoint: &e.URL,
		Credentials: credentials.NewStaticCredentialsProvider(e.AccessKeyID, e.SecretAccessKey, ""),
		HTTPClient:  awsclient.HTTPClient(e.RootCAs),
	})
	dlq, err := c.CreateQueue(t.Context(), &sqs.CreateQueueInput{
		QueueName:  aws.String("inbound-dlq"),
		Attributes: map[string]string{"MessageRetentionPeriod": "1209600"},
	})
	if err != nil {
		t.Fatalf("CreateQueue dlq: %v", err)
	}
	attrs, err := c.GetQueueAttributes(t.Context(), &sqs.GetQueueAttributesInput{
		QueueUrl: dlq.QueueUrl, AttributeNames: []types.QueueAttributeName{types.QueueAttributeNameQueueArn},
	})
	if err != nil {
		t.Fatal(err)
	}
	arn := attrs.Attributes[string(types.QueueAttributeNameQueueArn)]
	src, err := c.CreateQueue(t.Context(), &sqs.CreateQueueInput{
		QueueName: aws.String("inbound"),
		Attributes: map[string]string{
			"VisibilityTimeout":      strconv.Itoa(int(v / time.Second)),
			"MessageRetentionPeriod": "1209600",
			"RedrivePolicy":          fmt.Sprintf(`{"deadLetterTargetArn":%q,"maxReceiveCount":"10"}`, arn),
		},
	})
	if err != nil {
		t.Fatalf("CreateQueue source: %v", err)
	}
	srcAttrs, err := c.GetQueueAttributes(t.Context(), &sqs.GetQueueAttributesInput{
		QueueUrl: src.QueueUrl, AttributeNames: []types.QueueAttributeName{types.QueueAttributeNameQueueArn},
	})
	if err != nil {
		t.Fatal(err)
	}
	return queues{
		e: e, c: c, src: aws.ToString(src.QueueUrl), dlq: aws.ToString(dlq.QueueUrl), dlqARN: arn,
		srcARN: srcAttrs.Attributes[string(types.QueueAttributeNameQueueArn)], extensions: &atomic.Int32{},
	}
}

func (qs queues) open(t *testing.T, concurrency int) *queue.Queue {
	t.Helper()
	q, err := queue.Open(t.Context(), counting{qs.c, qs.extensions}, queue.Options{
		QueueURL: qs.src, DLQURL: qs.dlq, Concurrency: concurrency, MaxMessages: 10,
		BackoffCap: time.Second, AWSBackoffCap: time.Second,
		OnError: func(op queue.Op, err error) { t.Errorf("queue %v: %v", op, err) },
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return q
}

func (qs queues) send(t *testing.T, body string) {
	t.Helper()
	if _, err := qs.c.SendMessage(t.Context(), &sqs.SendMessageInput{QueueUrl: &qs.src, MessageBody: &body}); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
}

// depth is the number of visible plus in-flight messages.
func depth(t *testing.T, c *sqs.Client, url string) int {
	t.Helper()
	out, err := c.GetQueueAttributes(t.Context(), &sqs.GetQueueAttributesInput{
		QueueUrl: &url, AttributeNames: []types.QueueAttributeName{
			types.QueueAttributeNameApproximateNumberOfMessages,
			types.QueueAttributeNameApproximateNumberOfMessagesNotVisible,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, v := range out.Attributes {
		k, _ := strconv.Atoi(v)
		n += k
	}
	return n
}

// ReadRetention reads what the queues were created with (design §3.10).
func TestIntegrationReadRetention(t *testing.T) {
	t.Parallel()
	qs := emulatorQueues(t, 30*time.Second)
	r, err := queue.ReadRetention(t.Context(), qs.c, qs.src, qs.dlq)
	if err != nil {
		t.Fatalf("ReadRetention: %v", err)
	}
	want := queue.Retention{
		Visibility: 30 * time.Second, SourceRetention: 14 * 24 * time.Hour, DLQRetention: 14 * 24 * time.Hour,
		MaxReceiveCount: 10, RedriveTarget: qs.dlqARN, DLQARN: qs.dlqARN,
	}
	if r != want {
		t.Errorf("ReadRetention = %+v, want %+v", r, want)
	}
}

// run runs q with h until h calls stop, failing the test after a minute.
func run(t *testing.T, q *queue.Queue, h func(ctx context.Context, m *queue.Message, stop func())) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		q.Run(ctx, t.Context(), func(hctx context.Context, m *queue.Message) { h(hctx, m, stop) })
	}()
	select {
	case <-done:
	case <-time.After(time.Minute):
		stop()
		<-done
		t.Fatal("the handler did not stop the queue within a minute")
	}
}

var settleEntry = queue.DLQEntry{
	Reason: "bad_recipient", SESMessageID: "0000000000000001-aaaaaaaa",
	FailedIndices: []int{3, 1}, RedriveBy: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
}

// settle releases "release" on its first receive, sends "dlq" to the DLQ and deletes everything else.
func settle(ctx context.Context, m *queue.Message, first bool) error {
	switch {
	case m.Body == "release" && first:
		if err := m.Release(ctx); err != nil {
			return fmt.Errorf("release: %w", err)
		}
		return nil
	case m.Body == "dlq":
		if err := m.SendToDLQ(ctx, settleEntry); err != nil {
			return fmt.Errorf("send to dlq: %w", err)
		}
	}
	if err := m.Delete(ctx); err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	return nil
}

// Delete removes a message, SendToDLQ copies the body and attributes to the DLQ, and Release makes a message
// visible again with a higher receive count (design §3.1, §3.9).
func TestIntegrationSettle(t *testing.T) {
	t.Parallel()
	qs := emulatorQueues(t, 30*time.Second)
	q := qs.open(t, 3)
	for _, b := range []string{"delete", "dlq", "release"} {
		qs.send(t, b)
	}
	var mu sync.Mutex
	seen := map[string][]int{}
	var released []time.Time
	run(t, q, func(ctx context.Context, m *queue.Message, stop func()) {
		mu.Lock()
		seen[m.Body] = append(seen[m.Body], m.ReceiveCount)
		if m.Body == "release" {
			released = append(released, time.Now())
		}
		first := len(seen[m.Body]) == 1
		finished := len(seen) == 3 && len(seen["release"]) == 2
		mu.Unlock()
		if err := settle(ctx, m, first); err != nil {
			t.Errorf("%s: %v", m.Body, err)
		}
		if finished {
			stop()
		}
	})

	if got := seen["release"]; len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Errorf("receive counts of the released message = %v, want [1 2]", got)
	}
	// Release's backoff is at most BackoffCap (1 s); the visibility timeout alone would take 30 s.
	if len(released) == 2 && released[1].Sub(released[0]) > 10*time.Second {
		t.Errorf("released message came back after %v, want about a second", released[1].Sub(released[0]))
	}
	if n := depth(t, qs.c, qs.src); n != 0 {
		t.Errorf("source queue holds %d messages, want 0", n)
	}
	qs.checkDLQ(t)
}

// checkDLQ asserts the DLQ holds exactly the "dlq" message, with settleEntry as String attributes.
func (qs queues) checkDLQ(t *testing.T) {
	t.Helper()
	out, err := qs.c.ReceiveMessage(t.Context(), &sqs.ReceiveMessageInput{
		QueueUrl: &qs.dlq, WaitTimeSeconds: 1, MaxNumberOfMessages: 10, MessageAttributeNames: []string{"All"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Messages) != 1 || aws.ToString(out.Messages[0].Body) != "dlq" {
		t.Fatalf("DLQ holds %d messages, want the one sent there", len(out.Messages))
	}
	got := map[string]string{}
	for k, v := range out.Messages[0].MessageAttributes {
		got[k] = aws.ToString(v.StringValue)
		if aws.ToString(v.DataType) != "String" {
			t.Errorf("attribute %s has type %q, want String", k, aws.ToString(v.DataType))
		}
	}
	want := map[string]string{
		queue.AttrReason: "bad_recipient", queue.AttrSESMessageID: "0000000000000001-aaaaaaaa",
		queue.AttrFailedIndices: "1,3", queue.AttrRedriveBy: "2026-12-30T12:00:00Z",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("DLQ attributes = %v, want %v", got, want)
	}
}

// The heartbeat keeps a message hidden for longer than the visibility timeout, so no other worker receives
// it meanwhile (design §3.1).
func TestIntegrationHeartbeat(t *testing.T) {
	t.Parallel()
	qs := emulatorQueues(t, queue.MinVisibility)
	q := qs.open(t, 2)
	qs.send(t, "slow")
	var deliveries atomic.Int32
	run(t, q, func(ctx context.Context, m *queue.Message, stop func()) {
		deliveries.Add(1)
		select {
		case <-time.After(2*queue.MinVisibility + 5*time.Second):
		case <-ctx.Done():
			t.Errorf("handler context ended: %v", context.Cause(ctx))
		}
		if err := m.Delete(context.WithoutCancel(ctx)); err != nil {
			t.Errorf("Delete: %v", err)
		}
		stop()
	})
	if n := deliveries.Load(); n != 1 {
		t.Errorf("message delivered %d times while held, want 1", n)
	}
	// Every V/3 for 25 s at V = 10 s is about seven extensions; without them SQS would have redelivered.
	if n := qs.extensions.Load(); n < 2 {
		t.Errorf("%d visibility extensions while held, want at least 2", n)
	}
	if n := depth(t, qs.c, qs.src); n != 0 {
		t.Errorf("source queue holds %d messages, want 0", n)
	}
}

// A redrive from the DLQ keeps bridge_redrive_by, which the next receive reads (design §3.9, §3.10). The
// DLQ copy is received twice first, so the count after the move tells a reset (1) from a carried count (3),
// as the emulator does; real AWS resets it (design §3.9). The move names the destination: AWS fails a redrive
// to the original source with CouldNotDetermineMessageSource for a message sent to the DLQ with SendMessage.
func TestIntegrationRedrive(t *testing.T) {
	t.Parallel()
	qs := emulatorQueues(t, 30*time.Second)
	q := qs.open(t, 1)
	qs.send(t, "redrive")
	redriveBy := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var got []*queue.Message
	run(t, q, func(ctx context.Context, m *queue.Message, stop func()) {
		mu.Lock()
		got = append(got, m)
		n := len(got)
		mu.Unlock()
		if n > 1 {
			_ = m.Delete(ctx)
			stop()
			return
		}
		if err := m.SendToDLQ(ctx, queue.DLQEntry{Reason: "quota", RedriveBy: redriveBy}); err != nil {
			t.Errorf("SendToDLQ: %v", err)
		}
		if err := m.Delete(ctx); err != nil {
			t.Errorf("Delete: %v", err)
		}
		if c, err := qs.receiveDLQ(ctx, 2); err != nil || c != 2 {
			t.Errorf("DLQ receive count after two receives = %d, %v; want 2", c, err)
		}
		if _, err := qs.c.StartMessageMoveTask(ctx, &sqs.StartMessageMoveTaskInput{
			SourceArn: &qs.dlqARN, DestinationArn: &qs.srcARN,
		}); err != nil {
			t.Errorf("StartMessageMoveTask: %v", err)
		}
	})
	r := got[len(got)-1]
	if len(got) != 2 || r.Body != "redrive" || !r.RedriveBy.Equal(redriveBy) {
		t.Errorf("redriven message: %d receives, body %q, RedriveBy %v; want 2, %q, %v",
			len(got), r.Body, r.RedriveBy, "redrive", redriveBy)
	}
	// This pins the emulator's behaviour, not AWS's, which resets the count. If it changes, update design §3.9.
	if r.ReceiveCount != 3 {
		t.Errorf("receive count after two DLQ receives and a redrive = %d, want 3 (carried over; 1 = reset)", r.ReceiveCount)
	}
}

// receiveDLQ receives the DLQ's one message n times, making it visible again after each, and returns its
// last receive count. It runs inside a handler, so it reports errors rather than failing the test.
func (qs queues) receiveDLQ(ctx context.Context, n int) (int, error) {
	count := 0
	for range n {
		var msgs []types.Message
		for deadline := time.Now().Add(10 * time.Second); len(msgs) == 0 && time.Now().Before(deadline); {
			out, err := qs.c.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
				QueueUrl: &qs.dlq, WaitTimeSeconds: 1,
				MessageSystemAttributeNames: []types.MessageSystemAttributeName{
					types.MessageSystemAttributeNameApproximateReceiveCount,
				},
			})
			if err != nil {
				return 0, fmt.Errorf("receive from the dlq: %w", err)
			}
			msgs = out.Messages
		}
		if len(msgs) != 1 {
			return 0, fmt.Errorf("the dlq returned %d messages, want 1", len(msgs))
		}
		count, _ = strconv.Atoi(msgs[0].Attributes[string(types.MessageSystemAttributeNameApproximateReceiveCount)])
		if _, err := qs.c.ChangeMessageVisibility(ctx, &sqs.ChangeMessageVisibilityInput{
			QueueUrl: &qs.dlq, ReceiptHandle: msgs[0].ReceiptHandle, VisibilityTimeout: 0,
		}); err != nil {
			return 0, fmt.Errorf("make the dlq message visible: %w", err)
		}
	}
	return count, nil
}
