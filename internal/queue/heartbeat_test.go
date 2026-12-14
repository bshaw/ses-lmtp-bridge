// SPDX-License-Identifier: MIT

package queue_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

// hold runs q with one message h1, whose handler waits up to d for its context to end, and checks the
// context's cause: nil when it shouldn't end.
func hold(t *testing.T, q *queue.Queue, d time.Duration, want error) {
	t.Helper()
	handleOne(t, q, func(ctx context.Context, _ *queue.Message) {
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
		if got := context.Cause(ctx); !errors.Is(got, want) {
			t.Errorf("handler context cause = %v; want %v", got, want)
		}
	})
}

// TestHeartbeat checks design §3.1: every third of the visibility timeout the message is hidden for another
// whole timeout, the heartbeat counts as liveness, and it stops when the handler returns.
func TestHeartbeat(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)})}
		q := open(t, f, 30*time.Second, nil)
		start := time.Now()
		hold(t, q, 95*time.Second, nil)
		changes := f.changesFor("h1")
		if len(changes) != 9 {
			t.Fatalf("%d extensions in 95 s; want 9: %+v", len(changes), changes)
		}
		for i, c := range changes {
			if want := start.Add(time.Duration(i+1) * 10 * time.Second); c.secs != 30 || !c.at.Equal(want) {
				t.Errorf("extension %d = %+v; want 30 s at %v", i, c, want)
			}
		}
		if !q.Alive().Equal(changes[8].at) {
			t.Errorf("Alive = %v; want the last extension at %v", q.Alive(), changes[8].at)
		}
		time.Sleep(time.Minute)
		if n := len(f.changesFor("h1")); n != 9 {
			t.Errorf("%d extensions after the handler returned; want none", n-9)
		}
	})
}

// TestHeartbeatKeepsBusyPoolAlive is design §9 case 54, the liveness rule of §7: while every worker is busy,
// the loop stops receiving, and the heartbeat keeps /healthz passing.
func TestHeartbeatKeepsBusyPoolAlive(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)})}
		// A long visibility timeout: V/3 = 20 min would outlast a 10-minute window, so the heartbeat comes
		// every 30 s instead.
		q := open(t, f, time.Hour, nil)
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), func(context.Context, *queue.Message) { time.Sleep(time.Hour) })
		for range 59 {
			time.Sleep(time.Minute)
			if age := time.Since(q.Alive()); age > 30*time.Second {
				t.Fatalf("Alive is %v old with a busy pool; want at most 30 s", age)
			}
		}
		if len(f.receives) != 1 {
			t.Errorf("%d receives with the only worker busy; want 1", len(f.receives))
		}
		cancel()
		time.Sleep(time.Minute) // the handler returns, and so does Run
		synctest.Wait()
	})
}

// TestHeartbeatHoldLimit is design §9 case 55: the heartbeat stops before SQS's 12-hour limit for one receive
// and cancels the handler with ErrHoldLimit, never asking for more than the time left.
func TestHeartbeatHoldLimit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)})}
		q := open(t, f, 5*time.Hour, nil)
		start := time.Now()
		hold(t, q, 13*time.Hour, queue.ErrHoldLimit)
		limit := start.Add(12*time.Hour - time.Minute)
		for _, c := range f.changesFor("h1") {
			if end := c.at.Add(time.Duration(c.secs) * time.Second); end.After(limit) {
				t.Errorf("extension %+v runs to %v, past %v", c, end, limit)
			}
		}
		// Extensions every 30 s, each for 5 h until less is left, which they then ask for exactly. At 10 h
		// 19 min, less than V/3 (100 min) is left, and the heartbeat stops.
		checkHoldLimitExtensions(t, f.changesFor("h1"), start)
	})
}

// checkHoldLimitExtensions checks the extensions of a message received at start with V = 5 h.
func checkHoldLimitExtensions(t *testing.T, c []change, start time.Time) {
	t.Helper()
	const n = 1237 // 30 s × 1237 = 10 h 18 min 30 s, the last tick with more than 100 min left
	if len(c) != n || !c[0].at.Equal(start.Add(30*time.Second)) || c[n-1].secs != (100*60+30) || c[n-1-1].secs != 101*60 {
		t.Errorf("%d extensions, first %+v, last %+v; want %d from 30 s, the last for 100.5 min", len(c), c[0], c[len(c)-1], n)
	}
}

// TestHeartbeatLost is design §9 case 36: SQS refusing the receipt handle cancels the handler with ErrLost
// at once, so the bridge aborts before the final ".".
func TestHeartbeatLost(t *testing.T) {
	t.Parallel()
	for _, code := range []string{
		"ReceiptHandleIsInvalid", "MessageNotInflight", "AWS.SimpleQueueService.MessageNotInflight", "InvalidParameterValue",
	} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var log errorLog
				f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)}), change: func(change) error { return apiError(code) }}
				q := open(t, f, 30*time.Second, func(o *queue.Options) { o.OnError = log.add })
				start := time.Now()
				hold(t, q, time.Minute, queue.ErrLost)
				if c := f.changesFor("h1"); len(c) != 1 || !c[0].at.Equal(start.Add(10*time.Second)) {
					t.Errorf("changes %+v; want one, with no retry", c)
				}
				if ops, _ := log.get(); len(ops) != 1 || ops[0] != queue.OpHeartbeat {
					t.Errorf("reported %v", ops)
				}
			})
		})
	}
}

// TestHeartbeatRetries checks that a failed extension is retried quickly, with backoff, and that a success
// counts as liveness.
func TestHeartbeatRetries(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fails := 2
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)}), change: func(change) error {
			if fails > 0 {
				fails--
				return apiError("InternalError")
			}
			return nil
		}}
		q := open(t, f, 30*time.Second, nil)
		start := time.Now()
		hold(t, q, 15*time.Second, nil)
		c := f.changesFor("h1")
		if len(c) != 3 || c[1].at.Sub(c[0].at) > time.Second || c[2].at.Sub(c[1].at) > 2*time.Second {
			t.Errorf("changes %+v from %v; want two quick retries", c, start)
		}
		if !q.Alive().Equal(c[2].at) {
			t.Errorf("Alive = %v; want the successful retry at %v", q.Alive(), c[2].at)
		}
	})
}

// TestHeartbeatRetriesRunOut checks that failed extensions cancel the handler with ErrLost once retrying
// would run into the last third of the current timeout.
func TestHeartbeatRetriesRunOut(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log errorLog
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)}), change: func(change) error { return apiError("InternalError") }}
		q := open(t, f, 30*time.Second, func(o *queue.Options) { o.OnError = log.add })
		start := time.Now()
		hold(t, q, time.Minute, queue.ErrLost)
		c := f.changesFor("h1")
		// The receive's timeout ends at 30 s; no retry may start at 20 s or later.
		if last := c[len(c)-1].at; len(c) < 3 || !last.Before(start.Add(20*time.Second)) {
			t.Errorf("changes %+v from %v; want retries before 20 s", c, start)
		}
		if ops, _ := log.get(); len(ops) != len(c) {
			t.Errorf("reported %d failures for %d attempts", len(ops), len(c))
		}
	})
}

// TestHeartbeatStoppedDuringCall checks that an extension that fails because the handler returned meanwhile
// isn't reported.
func TestHeartbeatStoppedDuringCall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log errorLog
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)}), change: func(change) error {
			time.Sleep(2 * time.Second)
			return apiError("InternalError")
		}}
		q := open(t, f, 30*time.Second, func(o *queue.Options) { o.OnError = log.add })
		hold(t, q, 11*time.Second, nil)
		if ops, errs := log.get(); len(ops) != 0 {
			t.Errorf("reported %v %v", ops, errs)
		}
	})
}

// TestHeartbeatIgnoresShutdown checks that ending work doesn't stop the heartbeat: after the final ".", the
// bridge records results on a detached context (design §3.6 step 2), and the message must stay hidden.
func TestHeartbeatIgnoresShutdown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)})}
		q := open(t, f, 30*time.Second, nil)
		ctx, cancel := context.WithCancel(t.Context())
		work, stopWork := context.WithCancel(t.Context())
		go q.Run(ctx, work, func(hctx context.Context, _ *queue.Message) {
			cancel()
			stopWork()
			<-hctx.Done()
			time.Sleep(45 * time.Second)
		})
		synctest.Wait()
		time.Sleep(time.Minute)
		if n := len(f.changesFor("h1")); n != 4 {
			t.Errorf("%d extensions in 45 s after shutdown; want 4", n)
		}
	})
}

// slowOnce returns batch from a first receive that takes d, then long-polls empty.
func slowOnce(d time.Duration, batch []types.Message) func(context.Context, int) ([]types.Message, error) {
	next := once(batch)
	return func(ctx context.Context, n int) ([]types.Message, error) {
		if n == 0 {
			time.Sleep(d)
		}
		return next(ctx, n)
	}
}

// TestHeartbeatSlowReceive checks that the heartbeat counts from the start of the ReceiveMessage call that
// returned the message (design §3.1), which SQS's receive can't precede: a long poll that returns a message
// after 15 s leaves less than the whole timeout and less than 12 hours.
func TestHeartbeatSlowReceive(t *testing.T) {
	t.Parallel()
	t.Run("hold limit", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := &fakeAPI{receive: slowOnce(15*time.Second, []types.Message{msg("h1", 1)})}
			q := open(t, f, 5*time.Hour, nil)
			start := time.Now()
			hold(t, q, 13*time.Hour, queue.ErrHoldLimit)
			// As in TestHeartbeatHoldLimit, counted from the start of the receive, not its end.
			checkHoldLimitExtensions(t, f.changesFor("h1"), start)
		})
	})
	t.Run("retries", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := &fakeAPI{
				receive: slowOnce(15*time.Second, []types.Message{msg("h1", 1)}),
				change:  func(change) error { return apiError("InternalError") },
			}
			q := open(t, f, 30*time.Second, nil)
			start := time.Now()
			hold(t, q, time.Minute, queue.ErrLost)
			// A third of the timeout has passed on receipt, so the first extension is at once; the timeout
			// ends 30 s after the receive started, so retries stop before 20 s.
			c := f.changesFor("h1")
			if len(c) < 2 || !c[0].at.Equal(start.Add(15*time.Second)) || !c[len(c)-1].at.Before(start.Add(20*time.Second)) {
				t.Errorf("changes %+v from %v; want the first at 15 s and the last before 20 s", c, start)
			}
		})
	})
}

// arrives returns a receive that long-polls for the WaitTimeSeconds each call asks for, and returns m, d after
// it's made, from the poll open then (the next one, at a poll's end), as SQS does with a message sent to an
// idle queue. The reply carrying m reaches the bridge l later, as over a real network, so that receive can
// take longer than its poll.
func arrives(f *fakeAPI, d, l time.Duration, m types.Message) func(context.Context, int) ([]types.Message, error) {
	at := time.Now().Add(d)
	sent := false
	return func(ctx context.Context, n int) ([]types.Message, error) {
		f.mu.Lock()
		wait := time.Duration(f.receives[n].WaitTimeSeconds) * time.Second
		f.mu.Unlock()
		var batch []types.Message
		if left := time.Until(at); !sent && left < wait {
			wait, batch, sent = max(left, 0)+l, []types.Message{m}, true
		}
		select {
		case <-time.After(wait):
			return batch, nil
		case <-ctx.Done():
			return nil, fmt.Errorf("long poll: %w", ctx.Err())
		}
	}
}

// TestHeartbeatLateArrival checks design §3.1: the long poll waits at most V/3 in whole seconds, and at most
// 20 s, so a message that arrives late in a poll still leaves the first extension about a third of the
// timeout. With a fixed 20 s poll, the cases with latency were given up on as lost before any extension.
func TestHeartbeatLateArrival(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		v, arrival, latency time.Duration
		wait                int32
	}{
		{queue.MinVisibility, 7 * time.Second, 0, 3},
		{queue.MinVisibility, 6*time.Second - 100*time.Millisecond, 0, 3}, // the end of the second poll
		{queue.MinVisibility, 6*time.Second - 100*time.Millisecond, 900 * time.Millisecond, 3},
		{30 * time.Second, 20 * time.Second, 0, 10},
		{30 * time.Second, 20*time.Second - 100*time.Millisecond, 0, 10},
		{30 * time.Second, 20*time.Second - 100*time.Millisecond, 200 * time.Millisecond, 10},
		// V/3 isn't whole: truncated, not rounded.
		{11 * time.Second, 9*time.Second - 100*time.Millisecond, 0, 3},
		{59 * time.Second, 38 * time.Second, 0, 19},
		// The 20 s cap, the SQS maximum.
		{time.Minute, 20*time.Second - 100*time.Millisecond, 0, 20},
		{61 * time.Second, 20*time.Second - 100*time.Millisecond, 0, 20},
		{2 * time.Minute, 20*time.Second - 100*time.Millisecond, 0, 20},
		{12 * time.Hour, 20*time.Second - 100*time.Millisecond, 0, 20},
	} {
		t.Run(fmt.Sprintf("V=%v/arrival=%v/latency=%v", tc.v, tc.arrival, tc.latency), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := &fakeAPI{}
				f.receive = arrives(f, tc.arrival, tc.latency, msg("h1", 1))
				q := open(t, f, tc.v, nil)
				start := time.Now()
				hold(t, q, time.Minute, nil)
				for i, in := range f.receives {
					if in.WaitTimeSeconds != tc.wait {
						t.Errorf("receive %d: WaitTimeSeconds = %d; want %d", i, in.WaitTimeSeconds, tc.wait)
					}
				}
				// The receive that returned h1 started at the last poll boundary before its arrival. The first
				// extension is due min(V/3, 30 s) after that, or at once if the reply came later.
				wait := time.Duration(tc.wait) * time.Second
				first := start.Add(tc.arrival.Truncate(wait) + min(tc.v/3, 30*time.Second))
				if reply := start.Add(tc.arrival + tc.latency); reply.After(first) {
					first = reply
				}
				if c := f.changesFor("h1"); len(c) == 0 || !c[0].at.Equal(first) {
					t.Errorf("extensions %+v from %v; want the first at %v", c, start, first)
				}
			})
		})
	}
}

// TestHeartbeatHungCall checks that an extension SQS never answers is given up on in time: the handler is
// cancelled with ErrLost before the visibility timeout can run out (design §3.1, §9 case 36).
func TestHeartbeatHungCall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log errorLog
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)}), hang: func(change) bool { return true }}
		q := open(t, f, 30*time.Second, func(o *queue.Options) { o.OnError = log.add })
		start := time.Now()
		var lostAt time.Time
		handleOne(t, q, func(ctx context.Context, _ *queue.Message) {
			select {
			case <-time.After(time.Minute):
			case <-ctx.Done():
				lostAt = time.Now()
			}
			if got := context.Cause(ctx); !errors.Is(got, queue.ErrLost) {
				t.Errorf("handler context cause = %v; want ErrLost", got)
			}
		})
		if !lostAt.Equal(start.Add(20 * time.Second)) {
			t.Errorf("handler cancelled at %v; want at 20 s, from %v", lostAt, start)
		}
		if ops, _ := log.get(); len(ops) != 1 || ops[0] != queue.OpHeartbeat {
			t.Errorf("reported %v; want the one timed-out extension", ops)
		}
	})
}

// TestHeartbeatRecovers checks what a successful extension resets: the retry backoff starts again from its
// first step, and retries run until a third of the new timeout is left, not the receive's.
func TestHeartbeatRecovers(t *testing.T) {
	t.Parallel()
	t.Run("backoff", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			calls := 0
			f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)}), change: func(change) error {
				calls++
				if calls <= 3 || calls == 5 { // three failures, a success, then one more failure
					return apiError("InternalError")
				}
				return nil
			}}
			q := open(t, f, 30*time.Second, nil)
			hold(t, q, 40*time.Second, nil)
			c := f.changesFor("h1")
			if len(c) < 6 {
				t.Fatalf("changes %+v; want at least 6", c)
			}
			if d := c[5].at.Sub(c[4].at); d < 500*time.Millisecond || d > time.Second {
				t.Errorf("retry %v after the first failure since a success; want 0.5 to 1 s", d)
			}
		})
	})
	t.Run("deadline", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			calls := 0
			f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)}), change: func(change) error {
				calls++
				if calls == 1 {
					return nil
				}
				return apiError("InternalError")
			}}
			q := open(t, f, 30*time.Second, nil)
			start := time.Now()
			hold(t, q, time.Minute, queue.ErrLost)
			// The extension at 10 s hides the message until 40 s, so retries run until just before 30 s: later
			// than the receive's own deadline of 20 s.
			c := f.changesFor("h1")
			if last := c[len(c)-1].at; len(c) < 3 || !last.After(start.Add(20*time.Second)) || !last.Before(start.Add(30*time.Second)) {
				t.Errorf("changes %+v from %v; want retries between 20 and 30 s", c, start)
			}
		})
	})
}
