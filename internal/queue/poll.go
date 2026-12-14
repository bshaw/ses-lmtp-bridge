// SPDX-License-Identifier: MIT

package queue

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
)

// ErrNoHandle is a received message without a receipt handle, skipped and reported through OnError once per
// batch: without one it can't be deleted or kept hidden. A batch with no usable message at all is a failed
// receive, with the usual backoff.
var ErrNoHandle = errors.New("queue: received a message without a receipt handle")

// Handler processes one message. Its context is cancelled with cause ErrLost or ErrHoldLimit when the
// heartbeat can no longer keep the message hidden, and when work ends (see Run). The handler must settle the
// message itself: Delete, Release or SendToDLQ, or nothing, which leaves it to reappear after the visibility
// timeout. Once the context is cancelled, settling needs a context of its own, such as
// context.WithoutCancel(ctx) with a timeout: after ErrHoldLimit the bridge still releases the message.
type Handler func(ctx context.Context, m *Message)

// Run long-polls the source queue until ctx ends, handing each message to h on one of Concurrency workers,
// then waits for the workers and returns.
//
// Handlers' contexts derive from work, not ctx: ending ctx stops receiving, and ending work cancels the
// deliveries in flight. A context's deadline can't be added once it exists, so the shutdown deadline (design
// §3.11) reaches handlers only as work's cancellation; the caller must bound the final "." against that
// deadline itself (invariant 5). A batch can hold more messages than there are free workers; those wait,
// heartbeated, and messages still waiting when ctx ends are made visible again at once. A receive in flight
// when ctx ends is abandoned: any messages SQS returned to it stay hidden for one visibility timeout.
//
// Every received message's visibility is extended from its receipt until its handler returns, independently
// of ctx and work, so recording results after the final "." (design §3.6 step 2) isn't cut short.
func (q *Queue) Run(ctx, work context.Context, h Handler) {
	slots := make(chan struct{}, q.opts.Concurrency)
	var wg sync.WaitGroup
	defer wg.Wait()
	failures := 0
	for {
		if !acquire(ctx, slots) {
			return
		}
		batch, err := q.receive(ctx)
		if err != nil {
			<-slots
			if ctx.Err() != nil {
				return
			}
			q.report(OpReceive, err)
			failures++
			if !sleep(ctx, q.receiveDelay(failures, err)) {
				return
			}
			continue
		}
		failures = 0
		if !q.dispatch(ctx, work, h, batch, slots, &wg) {
			return
		}
	}
}

// dispatch hands a batch to workers, the first on the slot Run already holds. It reports false when ctx ended
// first, after giving back the messages still waiting.
func (q *Queue) dispatch(
	ctx, work context.Context, h Handler, batch []*Message, slots chan struct{}, wg *sync.WaitGroup,
) bool {
	if len(batch) == 0 {
		<-slots
		return true
	}
	jobs := make([]*job, len(batch))
	for i, m := range batch {
		jobs[i] = q.hold(work, m, wg)
	}
	for i, j := range jobs {
		if i > 0 && !acquire(ctx, slots) {
			q.giveBack(work, jobs[i:])
			return false
		}
		wg.Go(func() {
			defer func() { <-slots }()
			j.run(h)
		})
	}
	return true
}

// acquire takes a worker slot, or reports false once ctx has ended. A slot that frees up as ctx ends may
// still be taken; the receive that follows then fails at once, and a message already received is handled.
func acquire(ctx context.Context, slots chan struct{}) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// sleep waits for d, or reports false once ctx has ended.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// receiveDelay is the wait after the failures-th consecutive failed receive (design §3.1). Credential,
// permission, clock and TLS policy failures don't fix themselves quickly, so they wait the whole cap, and
// /healthz eventually fails (design §7). A first clock skew failure waits only the usual backoff: receives
// make one attempt (oneAttempt), and the SDK has corrected the client's clock offset for the next one.
func (q *Queue) receiveDelay(failures int, err error) time.Duration {
	switch awsclient.Classify(err) {
	case awsclient.ClassClockSkew:
		if failures > 1 {
			return q.opts.AWSBackoffCap
		}
	case awsclient.ClassAuth, awsclient.ClassTLSPolicy:
		return q.opts.AWSBackoffCap
	case awsclient.ClassOther, awsclient.ClassCanceled, awsclient.ClassThrottle, awsclient.ClassServer,
		awsclient.ClassClient, awsclient.ClassNetwork:
	}
	return awsDelay(failures, q.opts.AWSBackoffCap)
}

// oneAttempt turns off the SDK's retries for ReceiveMessage. The heartbeat counts from the start of the call,
// so a retry after a failed poll could leave a message arriving late in the second poll no time for its first
// extension (design §3.1). Run backs off after a failed receive instead.
func oneAttempt(o *sqs.Options) { o.RetryMaxAttempts = 1 }

func (q *Queue) receive(ctx context.Context) ([]*Message, error) {
	start := time.Now()
	out, err := q.api.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
		QueueUrl:            &q.opts.QueueURL,
		MaxNumberOfMessages: q.batch,
		WaitTimeSeconds:     q.wait,
		MessageSystemAttributeNames: []types.MessageSystemAttributeName{
			types.MessageSystemAttributeNameApproximateReceiveCount,
			types.MessageSystemAttributeNameSentTimestamp,
		},
		MessageAttributeNames: []string{AttrRedriveBy},
	}, oneAttempt)
	if err != nil {
		return nil, fmt.Errorf("queue: ReceiveMessage: %w", err)
	}
	msgs := make([]*Message, 0, len(out.Messages))
	for i := range out.Messages {
		if m, ok := q.newMessage(&out.Messages[i], start); ok {
			msgs = append(msgs, m)
		}
	}
	switch {
	case len(msgs) == 0 && len(out.Messages) > 0:
		// Nothing usable: a failed receive, so a broken endpoint gets the backoff instead of a spin.
		return nil, ErrNoHandle
	case len(msgs) < len(out.Messages):
		q.report(OpReceive, ErrNoHandle) // once per batch, so a broken endpoint can't flood the log
	}
	q.markAlive(time.Now())
	return msgs, nil
}

// job is a received message, heartbeated until its handler returns or it's given back.
type job struct {
	m      *Message
	ctx    context.Context // the handler's context
	cancel context.CancelCauseFunc
	stop   context.CancelFunc // stops the heartbeat
	done   chan struct{}      // closed when the heartbeat has stopped
}

// hold starts m's heartbeat, and lets m stop it.
func (q *Queue) hold(work context.Context, m *Message, wg *sync.WaitGroup) *job {
	j := &job{m: m, done: make(chan struct{})}
	j.ctx, j.cancel = context.WithCancelCause(work)
	var hb context.Context
	hb, j.stop = context.WithCancel(context.WithoutCancel(work))
	m.cancelHeartbeat = j.stop
	m.stopHeartbeat = sync.OnceFunc(func() {
		j.stop()
		<-j.done
	})
	wg.Go(func() {
		defer close(j.done)
		q.heartbeat(hb, m, j.cancel)
	})
	return j
}

func (j *job) run(h Handler) {
	defer j.end()
	h(j.ctx, j.m)
}

// end stops the heartbeat, if Delete or Release hasn't already, and waits for it.
func (j *job) end() {
	j.m.stopHeartbeat()
	j.cancel(context.Canceled)
}

// giveBack makes messages that never reached a worker visible again at once, all together, on a context
// that outlives work: if work has already ended, they'd otherwise stay hidden for the visibility timeout. Each
// waits first for its heartbeat to stop, which takes at most one attempt, 30 s, and normally one round trip.
func (q *Queue) giveBack(work context.Context, jobs []*job) {
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Go(func() {
			j.end() // can wait for an extension in flight, so the jobs stop together
			// The timeout starts after the stop, so a slow extension can't use it up.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(work), releaseTimeout)
			defer cancel()
			if err := j.m.setVisibility(ctx, 0); err != nil {
				q.report(OpRelease, err)
			}
		})
	}
	wg.Wait()
}

// heartbeat keeps m hidden (design §3.1) until ctx ends. Every heartbeatEvery, or every third of the
// visibility timeout V if that's shorter, it hides the message for another V. It cancels the handler through
// lost when it can't keep going: ErrHoldLimit when less than V/3 of the 12-hour limit is left, ErrLost when
// SQS refuses the receipt handle, or when a failed extension can't be retried before only V/3 of the current
// timeout is left. No attempt runs past that point, so the handler always learns with V/3 to spare.
func (q *Queue) heartbeat(ctx context.Context, m *Message, lost context.CancelCauseFunc) {
	margin := q.visibility / 3
	every := min(margin, heartbeatEvery)
	received := m.holdUntil.Add(holdMargin - maxHold)
	expiry := received.Add(q.visibility)
	next := received.Add(every)
	failures := 0
	for {
		if !sleep(ctx, time.Until(next)) {
			return
		}
		now := time.Now()
		left := m.holdUntil.Sub(now)
		if left <= margin {
			lost(ErrHoldLimit)
			return
		}
		deadline := expiry.Add(-margin)
		ext := min(q.visibility, left)
		// Stopping the heartbeat ends only its wait between beats. An attempt in flight runs to SQS's answer
		// (bounded by the deadline), so it can't be applied after a Release or Delete that follows the stop.
		cctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), minTime(now.Add(every), deadline))
		err := m.setVisibility(cctx, ext)
		cancel()
		switch {
		case err == nil:
			failures = 0
			expiry, next = now.Add(ext), now.Add(every)
			q.markAlive(time.Now())
			continue
		case ctx.Err() != nil:
			return
		}
		q.report(OpHeartbeat, err)
		failures++
		next = time.Now().Add(awsDelay(failures, every))
		if handleGone(err) || !next.Before(deadline) {
			lost(ErrLost)
			return
		}
	}
}

// handleGone reports an extension SQS refused for good: the receipt handle is invalid or expired, or the
// message is no longer in flight. Under the JSON protocol the SDK reports SQS's query-compatible codes.
func handleGone(err error) bool {
	switch awsclient.Code(err) {
	case "ReceiptHandleIsInvalid", "MessageNotInflight", "AWS.SimpleQueueService.MessageNotInflight",
		"InvalidParameterValue":
		return true
	}
	return false
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
