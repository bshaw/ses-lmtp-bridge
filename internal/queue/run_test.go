// SPDX-License-Identifier: MIT

package queue_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

// errorLog collects what Options.OnError reports.
type errorLog struct {
	mu   sync.Mutex
	ops  []queue.Op
	errs []error
}

func (l *errorLog) add(op queue.Op, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ops, l.errs = append(l.ops, op), append(l.errs, err)
}

func (l *errorLog) get() ([]queue.Op, []error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.ops), slices.Clone(l.errs)
}

// handleOne runs q until it has handed one message to h, then stops receiving and waits for Run to return.
func handleOne(t *testing.T, q *queue.Queue, h queue.Handler) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		q.Run(ctx, t.Context(), func(hctx context.Context, m *queue.Message) {
			defer cancel()
			h(hctx, m)
		})
	}()
	// A queue that never hands over a message fails the test, rather than polling and backing off until the
	// test binary's timeout. The bound is past the 12-hour hold limit; inside a synctest bubble it is fake time.
	select {
	case <-done:
	case <-time.After(48 * time.Hour):
		cancel()
		<-done
		t.Fatal("Run didn't finish handling a message within 48 hours")
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)})}
		q := open(t, f, time.Minute, nil)
		handleOne(t, q, func(ctx context.Context, m *queue.Message) {
			if err := m.Delete(ctx); err != nil {
				t.Error(err)
			}
			f.delErr = apiError("InternalError")
			if err := m.Delete(ctx); !errors.Is(err, f.delErr) {
				t.Errorf("Delete = %v; want the API error in the chain", err)
			}
		})
		if len(f.deletes) != 2 || aws.ToString(f.deletes[0].QueueUrl) != queueURL || aws.ToString(f.deletes[0].ReceiptHandle) != "h1" {
			t.Errorf("deletes %+v", f.deletes)
		}
	})
}

// TestRelease checks the temporary-failure backoff of design §3.1, and §9 case 53: a message without a
// receive count gets the whole range up to the cap.
func TestRelease(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		count   int
		cap     time.Duration
		maxSecs int32
	}{
		{"first receive", 1, 15 * time.Minute, 1},
		{"fifth receive", 5, 15 * time.Minute, 16},
		{"capped", 30, 15 * time.Minute, 900},
		{"no receive count", 0, 15 * time.Minute, 900},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { checkRelease(t, tc.count, tc.cap, tc.maxSecs) })
		})
	}
	t.Run("error", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			cause := apiError("ReceiptHandleIsInvalid")
			f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)}), change: func(change) error { return cause }}
			q := open(t, f, time.Minute, nil)
			handleOne(t, q, func(ctx context.Context, m *queue.Message) {
				if err := m.Release(ctx); !errors.Is(err, cause) {
					t.Errorf("Release = %v; want the API error in the chain", err)
				}
			})
		})
	})
}

// checkRelease releases a message received count times 200 times, and checks each delay is in [0, maxSecs]
// and that they vary.
func checkRelease(t *testing.T, count int, limit time.Duration, maxSecs int32) {
	t.Helper()
	f := &fakeAPI{receive: once([]types.Message{msg("h1", count)})}
	q := open(t, f, time.Minute, func(o *queue.Options) { o.BackoffCap = limit })
	handleOne(t, q, func(ctx context.Context, m *queue.Message) {
		for range 200 {
			if err := m.Release(ctx); err != nil {
				t.Error(err) // not Fatal: this is a worker goroutine
				return
			}
		}
	})
	seen := map[int32]bool{}
	var top int32
	for _, c := range f.changesFor("h1") {
		if c.secs < 0 || c.secs > maxSecs {
			t.Fatalf("Release set %d s; want 0 to %d", c.secs, maxSecs)
		}
		seen[c.secs] = true
		top = max(top, c.secs)
	}
	if len(seen) < 2 {
		t.Errorf("Release never varied: %v", seen)
	}
	// Full jitter over the whole range: 200 draws all below three quarters of it is a 0.75^200 chance, so a
	// lower ceiling (the wrong cap, or the wrong count) shows up.
	if top*4 < maxSecs*3 {
		t.Errorf("Release never set more than %d s; want the range up to %d", top, maxSecs)
	}
}

// TestReleaseNearHoldLimit is the release half of design §9 case 55: Release stays inside the 12 hours one receive may keep a message
// hidden: SQS refuses a longer timeout, which would leave the message hidden until its current one ran out.
func TestReleaseNearHoldLimit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 0)})}
		q := open(t, f, 12*time.Hour, func(o *queue.Options) { o.BackoffCap = 12 * time.Hour })
		start := time.Now()
		handleOne(t, q, releaseAfterHoldLimit(t))
		all := f.changesFor("h1")
		// The heartbeat extends every 30 s until less than 4 h (V/3) of the limit is left, at 7 h 59 min;
		// every change from 10 h on is a Release.
		i := slices.IndexFunc(all, func(c change) bool { return !c.at.Before(start.Add(10 * time.Hour)) })
		if i != 957 || len(all)-i != 51 {
			t.Fatalf("%d extensions and %d releases; want 957 and 51", i, len(all)-i)
		}
		changes := all[i-1:]
		left := int32((2*time.Hour - time.Minute) / time.Second)
		for _, c := range changes[1 : len(changes)-1] {
			if c.secs > left {
				t.Fatalf("Release at 10 h set %d s; want at most %d", c.secs, left)
			}
		}
		if last := changes[len(changes)-1]; last.secs != 0 {
			t.Errorf("Release past the limit set %d s; want 0", last.secs)
		}
	})
}

// releaseAfterHoldLimit is TestReleaseNearHoldLimit's handler: at 10 h it releases 50 times, then once
// more past the 12-hour limit.
func releaseAfterHoldLimit(t *testing.T) queue.Handler {
	t.Helper()
	return func(hctx context.Context, m *queue.Message) {
		time.Sleep(10 * time.Hour)
		// The heartbeat cancelled hctx at 8 h with ErrHoldLimit; like the bridge, release on a context that
		// outlives it.
		if cause := context.Cause(hctx); !errors.Is(cause, queue.ErrHoldLimit) {
			t.Errorf("handler context cause at 10 h = %v; want ErrHoldLimit", cause)
		}
		ctx := context.WithoutCancel(hctx)
		for range 50 {
			if err := m.Release(ctx); err != nil {
				t.Error(err) // not Fatal: this is a worker goroutine
				return
			}
		}
		time.Sleep(3 * time.Hour) // past the limit: visible at once
		if err := m.Release(ctx); err != nil {
			t.Error(err)
		}
	}
}

func TestSendToDLQ(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)})}
		q := open(t, f, time.Minute, nil)
		redrive := time.Date(2001, 2, 3, 4, 5, 6, 0, time.FixedZone("x", 3600))
		handleOne(t, q, func(ctx context.Context, m *queue.Message) {
			if err := m.SendToDLQ(ctx, queue.DLQEntry{
				Reason: "rcpt_rejected", SESMessageID: "abc123", FailedIndices: []int{7, 0, 3}, RedriveBy: redrive,
			}); err != nil {
				t.Error(err)
			}
			if err := m.SendToDLQ(ctx, queue.DLQEntry{Reason: "bad_notification"}); err != nil {
				t.Error(err)
			}
			if err := m.SendToDLQ(ctx, queue.DLQEntry{SESMessageID: "abc123"}); !errors.Is(err, queue.ErrReason) {
				t.Errorf("SendToDLQ without a reason = %v", err)
			}
			f.sendErr = apiError("AccessDenied")
			if err := m.SendToDLQ(ctx, queue.DLQEntry{Reason: "virus"}); !errors.Is(err, f.sendErr) {
				t.Errorf("SendToDLQ = %v; want the API error in the chain", err)
			}
		})
		if len(f.sends) != 3 {
			t.Fatalf("%d sends; want 3 (none without a reason)", len(f.sends))
		}
		for _, s := range f.sends {
			if aws.ToString(s.QueueUrl) != dlqURL || aws.ToString(s.MessageBody) != "body-h1" || s.DelaySeconds != 0 {
				t.Errorf("send %+v", s)
			}
		}
		want := map[string]string{
			queue.AttrReason: "rcpt_rejected", queue.AttrSESMessageID: "abc123",
			queue.AttrFailedIndices: "0,3,7", queue.AttrRedriveBy: "2001-02-03T03:05:06Z",
		}
		checkAttrs(t, f.sends[0].MessageAttributes, want)
		checkAttrs(t, f.sends[1].MessageAttributes, map[string]string{queue.AttrReason: "bad_notification"})
	})
}

func checkAttrs(t *testing.T, got map[string]types.MessageAttributeValue, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("attributes %v; want %v", got, want)
	}
	for k, v := range want {
		a := got[k]
		if aws.ToString(a.DataType) != "String" || aws.ToString(a.StringValue) != v {
			t.Errorf("attribute %s = %s %q; want String %q", k, aws.ToString(a.DataType), aws.ToString(a.StringValue), v)
		}
	}
}

// TestReceiveRequest checks the long poll and the attributes asked for (design §3.1, §3.9).
func TestReceiveRequest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{}
		q := open(t, f, time.Minute, func(o *queue.Options) { o.MaxMessages, o.Concurrency = 7, 2 })
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), nil)
		time.Sleep(time.Minute + time.Second) // three empty long polls, and a fourth started
		cancel()
		synctest.Wait()
		if len(f.receives) != 4 {
			t.Fatalf("%d receives in a minute of 20 s long polls; want 4", len(f.receives))
		}
		in := f.receives[0]
		if aws.ToString(in.QueueUrl) != queueURL || in.MaxNumberOfMessages != 7 || in.WaitTimeSeconds != 20 ||
			in.VisibilityTimeout != 0 ||
			!slices.Equal(in.MessageSystemAttributeNames, []types.MessageSystemAttributeName{"ApproximateReceiveCount", "SentTimestamp"}) ||
			!slices.Equal(in.MessageAttributeNames, []string{queue.AttrRedriveBy}) {
			t.Errorf("ReceiveMessage %+v", in)
		}
		if !q.Alive().Equal(time.Now().Add(-time.Second)) {
			t.Errorf("Alive = %v; want the end of the last long poll", q.Alive())
		}
	})
}

// TestReceiveErrors checks the poll loop's backoff (design §3.1): it reports each failure, never retries at
// once, waits the whole cap after credential or TLS policy errors and after a second clock skew error in a
// row (the first gets the SDK's corrected offset a quick retry), and stops counting at a success.
func TestReceiveErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		err      error
		min, max []time.Duration // the waits after the 1st, 2nd and 3rd failure
	}{
		{
			"throttle", apiError("ThrottlingException"),
			[]time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second},
			[]time.Duration{time.Second, 2 * time.Second, 4 * time.Second},
		},
		{
			"auth", apiError("AccessDenied"),
			[]time.Duration{time.Minute, time.Minute, time.Minute},
			[]time.Duration{time.Minute, time.Minute, time.Minute},
		},
		{
			"clock skew", apiError("RequestExpired"),
			[]time.Duration{500 * time.Millisecond, time.Minute, time.Minute},
			[]time.Duration{time.Second, time.Minute, time.Minute},
		},
		{
			"TLS policy", fmt.Errorf("dial: %w", awsclient.ErrPlaintext),
			[]time.Duration{time.Minute, time.Minute, time.Minute},
			[]time.Duration{time.Minute, time.Minute, time.Minute},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { checkReceiveErrors(t, tc.err, tc.min, tc.max) })
		})
	}
}

// checkReceiveErrors fails receives 1 to 3 with cause, succeeds once, then fails once more, and checks the
// waits between them.
func checkReceiveErrors(t *testing.T, cause error, minWait, maxWait []time.Duration) {
	t.Helper()
	var at []time.Time
	f := &fakeAPI{receive: func(ctx context.Context, n int) ([]types.Message, error) {
		at = append(at, time.Now())
		if n < 3 || n == 4 {
			return nil, cause
		}
		if n == 3 {
			return nil, nil
		}
		<-ctx.Done() // no further success, so Alive stays at the one above
		return nil, ctx.Err()
	}}
	var log errorLog
	q := open(t, f, time.Minute, func(o *queue.Options) { o.OnError = log.add })
	aliveAtOpen := q.Alive()
	ctx, cancel := context.WithCancel(t.Context())
	go q.Run(ctx, t.Context(), nil)
	time.Sleep(10 * time.Minute)
	cancel()
	synctest.Wait()
	for i := range 3 {
		if d := at[i+1].Sub(at[i]); d < minWait[i] || d > maxWait[i] {
			t.Errorf("wait after failure %d = %v; want %v to %v", i+1, d, minWait[i], maxWait[i])
		}
	}
	// Failure 4 follows a success, so its wait starts again from the first step.
	if d := at[5].Sub(at[4]); d < minWait[0] || d > maxWait[0] {
		t.Errorf("wait after a failure that follows a success = %v; want %v to %v", d, minWait[0], maxWait[0])
	}
	ops, errs := log.get()
	if len(errs) != 4 || !errors.Is(errs[0], cause) || slices.ContainsFunc(ops, func(o queue.Op) bool { return o != queue.OpReceive }) {
		t.Errorf("reported %v %v; want 4 receive failures", ops, errs)
	}
	if !q.Alive().Equal(at[3]) || !q.Alive().After(aliveAtOpen) {
		t.Errorf("Alive = %v; want the one successful receive at %v", q.Alive(), at[3])
	}
}

// TestReceiveErrorsCapped checks that the poll loop's backoff after repeated failures levels off at
// AWS_BACKOFF_CAP, with equal jitter (design §3.1): between half and all of it, never the message cap.
func TestReceiveErrorsCapped(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var at []time.Time
		f := &fakeAPI{receive: func(context.Context, int) ([]types.Message, error) {
			at = append(at, time.Now())
			return nil, apiError("ServiceUnavailable")
		}}
		q := open(t, f, time.Minute, func(o *queue.Options) { o.AWSBackoffCap, o.BackoffCap = time.Minute, time.Hour })
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), nil)
		time.Sleep(10 * time.Minute) // at most 24 failures: 63 s for the first six, then at least 30 s each
		cancel()
		synctest.Wait()
		if len(at) < 12 {
			t.Fatalf("%d receives in 10 minutes; want at least 12", len(at))
		}
		// From the 7th failure on, 1 s × 2^(k−1) is past the minute.
		for i := 7; i < len(at); i++ {
			if d := at[i].Sub(at[i-1]); d < 30*time.Second || d > time.Minute {
				t.Errorf("wait after failure %d = %v; want 30 s to 1 min", i, d)
			}
		}
	})
}

// TestRunStopsWhileBackingOff checks that ending ctx ends a backoff wait.
func TestRunStopsWhileBackingOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: func(context.Context, int) ([]types.Message, error) { return nil, apiError("AccessDenied") }}
		q := open(t, f, time.Minute, nil)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			q.Run(ctx, t.Context(), nil)
		}()
		time.Sleep(time.Second)
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("Run still running after ctx ended")
		}
		if len(f.receives) != 1 {
			t.Errorf("%d receives; want 1", len(f.receives))
		}
	})
}

// TestRunCancelledDuringReceive checks that a receive that ends because ctx ended isn't reported.
func TestRunCancelledDuringReceive(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log errorLog
		q := open(t, &fakeAPI{}, time.Minute, func(o *queue.Options) { o.OnError = log.add })
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), nil)
		time.Sleep(5 * time.Second)
		cancel()
		synctest.Wait()
		if ops, _ := log.get(); len(ops) != 0 {
			t.Errorf("reported %v", ops)
		}
	})
}

// names are message handles, one letter each.
const names = "abcdefghijkl"

// TestWorkers checks the pool: no more than Concurrency handlers at once, every message handled once, and a
// receive only when a worker is free.
func TestWorkers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		next := 0
		f := &fakeAPI{receive: func(_ context.Context, n int) ([]types.Message, error) {
			if n >= 4 {
				time.Sleep(20 * time.Second)
				return nil, nil
			}
			mu.Lock() // never held while sleeping: synctest doesn't count a goroutine blocked on a mutex as idle
			defer mu.Unlock()
			var batch []types.Message
			for range 3 {
				batch = append(batch, msg(names[next:next+1], 1))
				next++
			}
			return batch, nil
		}}
		q := open(t, f, time.Minute, func(o *queue.Options) { o.Concurrency, o.MaxMessages = 2, 3 })
		var running, peak int
		var handled []string
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), func(_ context.Context, m *queue.Message) {
			mu.Lock()
			running++
			peak = max(peak, running)
			handled = append(handled, m.ID)
			mu.Unlock()
			time.Sleep(10 * time.Second)
			mu.Lock()
			running--
			mu.Unlock()
		})
		time.Sleep(5 * time.Minute)
		cancel()
		time.Sleep(time.Minute) // the last receive and handlers return
		synctest.Wait()
		if peak != 2 {
			t.Errorf("peak concurrency %d; want 2", peak)
		}
		slices.Sort(handled)
		want := []string{}
		for i := range 12 {
			want = append(want, "id-"+names[i:i+1])
		}
		if !slices.Equal(handled, want) {
			t.Errorf("handled %v; want %v", handled, want)
		}
	})
}

// TestShutdown checks design §3.11 at the queue: ending ctx stops receiving at once, the handler in flight
// keeps running on work, messages still waiting for a worker are made visible again, and Run returns only
// after the handler.
func TestShutdown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1), msg("h2", 1), msg("h3", 1)})}
		q := open(t, f, time.Minute, func(o *queue.Options) { o.MaxMessages = 3 })
		ctx, cancel := context.WithCancel(t.Context())
		work, stopWork := context.WithCancel(t.Context())
		release := make(chan struct{})
		var handled []string
		var handlerErr error
		hctxs := make(chan context.Context, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			q.Run(ctx, work, func(hctx context.Context, m *queue.Message) {
				handled = append(handled, m.ID)
				hctxs <- hctx
				<-release
				handlerErr = hctx.Err()
			})
		}()
		time.Sleep(30 * time.Second)             // h1 is being handled; h2 and h3 wait, heartbeated
		checkLastChange(t, f, 1, 60, "h2", "h3") // one heartbeat each
		cancel()
		synctest.Wait()
		checkLastChange(t, f, 2, 0, "h2", "h3") // made visible
		if err := (<-hctxs).Err(); err != nil {
			t.Errorf("handler context ended with ctx (%v); want it to last until work ends", err)
		}
		select {
		case <-done:
			t.Fatal("Run returned with a handler in flight")
		default:
		}
		time.Sleep(time.Minute)
		if c := f.changesFor("h2"); len(c) != 2 {
			t.Errorf("h2 heartbeated after it was given back: %+v", c)
		}
		stopWork()
		close(release)
		<-done
		if !slices.Equal(handled, []string{"id-h1"}) || !errors.Is(handlerErr, context.Canceled) {
			t.Errorf("handled %v, handler context %v", handled, handlerErr)
		}
		if len(f.receives) != 1 {
			t.Errorf("%d receives; want 1", len(f.receives))
		}
	})
}

// checkLastChange checks that each handle had n visibility changes, the last to secs.
func checkLastChange(t *testing.T, f *fakeAPI, n int, secs int32, handles ...string) {
	t.Helper()
	for _, h := range handles {
		if c := f.changesFor(h); len(c) != n || c[n-1].secs != secs {
			t.Errorf("%s: changes %+v; want %d, the last to %d s", h, c, n, secs)
		}
	}
}

// TestShutdownGiveBackError checks that a failed give-back is reported, and that the rest are still tried.
func TestShutdownGiveBackError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log errorLog
		cause := apiError("InternalError")
		f := &fakeAPI{
			receive: once([]types.Message{msg("h1", 1), msg("h2", 1), msg("h3", 1)}),
			change: func(c change) error {
				if c.secs == 0 && c.handle == "h2" {
					return cause
				}
				return nil
			},
		}
		q := open(t, f, time.Minute, func(o *queue.Options) { o.MaxMessages, o.OnError = 3, log.add })
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), func(context.Context, *queue.Message) { cancel() })
		synctest.Wait()
		ops, errs := log.get()
		if !slices.Equal(ops, []queue.Op{queue.OpRelease}) || !errors.Is(errs[0], cause) {
			t.Errorf("reported %v %v; want one release failure", ops, errs)
		}
		if c := f.changesFor("h3"); len(c) != 1 || c[0].secs != 0 {
			t.Errorf("h3 changes %+v; want given back", c)
		}
	})
}

// TestGiveBackAfterHeartbeat checks that a message waiting for a worker is given back only once its
// heartbeat has stopped: an extension still in flight could otherwise reach SQS after the release and hide
// the message again for a whole timeout (design §3.11: "made visible again at once").
func TestGiveBackAfterHeartbeat(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var events []string // what SQS applied to h2, in order
		f := &fakeAPI{
			receive: once([]types.Message{msg("h1", 1), msg("h2", 1)}),
			change: func(c change) error {
				if c.handle != "h2" {
					return nil
				}
				if c.secs != 0 {
					time.Sleep(2 * time.Second) // a slow extension, already sent: stopping can't recall it
				}
				mu.Lock()
				defer mu.Unlock()
				events = append(events, fmt.Sprintf("%d@%v", c.secs, time.Since(c.at)))
				return nil
			},
		}
		q := open(t, f, time.Minute, func(o *queue.Options) { o.MaxMessages = 2 })
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), func(context.Context, *queue.Message) {
			time.Sleep(21 * time.Second) // h2's first extension started at 20 s and lands at 22 s
			cancel()
			time.Sleep(time.Minute)
		})
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if len(events) != 2 || events[1] != "0@0s" {
			t.Errorf("h2 changes applied %v; want the extension, then the release", events)
		}
	})
}

// TestRunEndedBeforeStart checks that a ctx that has already ended receives nothing.
func TestRunEndedBeforeStart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{}
		q := open(t, f, time.Minute, nil)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		q.Run(ctx, t.Context(), nil)
		if len(f.receives) != 0 {
			t.Errorf("%d receives", len(f.receives))
		}
	})
}
