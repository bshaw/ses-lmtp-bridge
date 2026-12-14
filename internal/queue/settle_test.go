// SPDX-License-Identifier: MIT

package queue_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

// TestReleaseNotOverwrittenByHeartbeat checks that Release stops the heartbeat and waits for it: otherwise an
// extension in flight when the handler calls Release (200 ms of latency here) reaches SQS after it, and the
// message stays hidden for the whole visibility timeout instead of the backoff Release chose.
func TestReleaseNotOverwrittenByHeartbeat(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 30)}), latency: func(c change) time.Duration {
			if c.secs == 30 { // a heartbeat extension: slower to arrive
				return 200 * time.Millisecond
			}
			return time.Millisecond
		}}
		q := open(t, f, 30*time.Second, func(o *queue.Options) { o.BackoffCap = 20 * time.Second })
		handleOne(t, q, func(ctx context.Context, m *queue.Message) {
			time.Sleep(10*time.Second + 100*time.Millisecond) // the heartbeat started at 10 s
			if err := m.Release(ctx); err != nil {
				t.Error(err)
			}
		})
		time.Sleep(time.Second) // every change sent has been applied
		f.mu.Lock()
		defer f.mu.Unlock()
		if last := f.applied[len(f.applied)-1]; last.secs == 30 {
			t.Errorf("visibility changes applied %v: the heartbeat overwrote Release", f.applied)
		}
	})
}

// TestDeleteStopsHeartbeat checks that no extension follows Delete: on a deleted message it would fail,
// raise a false heartbeat alert and cancel the handler with ErrLost after the message was settled.
func TestDeleteStopsHeartbeat(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log errorLog
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)})}
		q := open(t, f, 30*time.Second, func(o *queue.Options) { o.OnError = log.add })
		handleOne(t, q, func(ctx context.Context, m *queue.Message) {
			time.Sleep(5 * time.Second)
			if err := m.Delete(ctx); err != nil {
				t.Error(err)
			}
			time.Sleep(time.Minute) // the handler goes on after settling
			if cause := context.Cause(ctx); cause != nil {
				t.Errorf("handler context ended after Delete: %v", cause)
			}
		})
		if c := f.changesFor("h1"); len(c) != 0 {
			t.Errorf("extensions after Delete: %+v", c)
		}
		if ops, _ := log.get(); len(ops) != 0 {
			t.Errorf("reported %v", ops)
		}
	})
}

// TestRedaction checks that no fmt verb or LogValue prints a Message's body or receipt handle, which carry
// addresses, headers and a capability (design §5.2).
func TestRedaction(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const secret = "alice@example.com"
		in := msg("m1", 2)
		in.ReceiptHandle = aws.String("handle-canary")
		in.Body = aws.String(`{"mail":{"source":"` + secret + `"}}`)
		f := &fakeAPI{receive: once([]types.Message{in})}
		q := open(t, f, 30*time.Second, nil)
		handleOne(t, q, func(_ context.Context, m *queue.Message) {
			outs := append([]string{fmt.Sprint(m.LogValue()), m.String(), m.GoString()}, jsonForms(t, m)...)
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%T %[1]v"} {
				outs = append(outs, fmt.Sprintf(verb, m), fmt.Sprintf(verb, *m), fmt.Sprintf(verb, []any{m}))
			}
			for _, out := range outs {
				if strings.Contains(out, secret) || strings.Contains(out, "canary") || strings.Contains(out, "mail") {
					t.Errorf("leaked: %s", out)
				}
			}
			if want := `queue.Message{ID:"id-m1" ReceiveCount:2 SentAt:2000-01-01T00:00:00Z}`; m.String() != want {
				t.Errorf("String = %s; want %s", m.String(), want)
			}
		})
	})
}

// TestGiveBackAfterWorkEnded checks that waiting messages are still made visible at once when work ended
// before ctx (design §3.11): a give-back on work's context would fail, leaving them hidden for V.
func TestGiveBackAfterWorkEnded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1), msg("h2", 1), msg("h3", 1)})}
		q := open(t, f, time.Minute, func(o *queue.Options) { o.MaxMessages = 3 })
		ctx, cancel := context.WithCancel(t.Context())
		work, stopWork := context.WithCancel(t.Context())
		go q.Run(ctx, work, func(hctx context.Context, _ *queue.Message) {
			stopWork()
			cancel()
			<-hctx.Done()
		})
		synctest.Wait()
		for _, h := range []string{"h2", "h3"} {
			if c := f.changesFor(h); len(c) != 1 || c[0].secs != 0 {
				t.Errorf("%s: changes %+v; want made visible", h, c)
			}
		}
	})
}

// jsonForms encodes m with encoding/json as a pointer, a value and a struct field of each.
func jsonForms(t *testing.T, m *queue.Message) []string {
	t.Helper()
	var outs []string
	for _, v := range []any{m, *m, struct{ M queue.Message }{*m}, struct{ M *queue.Message }{m}} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Error(err)
		}
		outs = append(outs, string(b))
	}
	return outs
}

// TestNoUsableMessage checks that a receive returning only messages without receipt handles is a failed
// receive: it backs off instead of spinning, and doesn't count as liveness.
func TestNoUsableMessage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var at []time.Time
		f := &fakeAPI{receive: func(context.Context, int) ([]types.Message, error) {
			at = append(at, time.Now())
			return []types.Message{{MessageId: aws.String("m")}}, nil
		}}
		var log errorLog
		q := open(t, f, time.Minute, func(o *queue.Options) { o.OnError = log.add })
		opened := q.Alive()
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), nil)
		time.Sleep(10 * time.Second)
		cancel()
		synctest.Wait()
		for i := 1; i < len(at); i++ {
			if d := at[i].Sub(at[i-1]); d < 500*time.Millisecond {
				t.Errorf("receive %d came %v after the one before; want a backoff", i, d)
			}
		}
		ops, errs := log.get()
		if len(at) < 2 || len(errs) != len(at) || !errors.Is(errs[0], queue.ErrNoHandle) || ops[0] != queue.OpReceive {
			t.Errorf("%d receives, reported %v %v; want one ErrNoHandle each", len(at), ops, errs)
		}
		if !q.Alive().Equal(opened) {
			t.Errorf("Alive moved to %v", q.Alive())
		}
	})
}

// TestDeleteDoesNotWait checks that Delete doesn't wait for a hung extension: the wait isn't in the shutdown
// budget (design §3.11), and an extension landing after the delete is harmless and unreported.
func TestDeleteDoesNotWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log errorLog
		f := &fakeAPI{receive: once([]types.Message{msg("h1", 1)}), hang: func(change) bool { return true }}
		q := open(t, f, 30*time.Second, func(o *queue.Options) { o.OnError = log.add })
		handleOne(t, q, func(ctx context.Context, m *queue.Message) {
			time.Sleep(11 * time.Second) // an extension has hung since 10 s
			start := time.Now()
			if err := m.Delete(ctx); err != nil {
				t.Error(err)
			}
			if d := time.Since(start); d != 0 {
				t.Errorf("Delete waited %v", d)
			}
		})
		if ops, _ := log.get(); len(ops) != 0 {
			t.Errorf("reported %v", ops)
		}
	})
}

// TestGiveBackAfterSlowStop checks that a give-back's timeout starts only once its heartbeat has stopped, so
// an extension slow to be answered can't use it up.
func TestGiveBackAfterSlowStop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeAPI{
			receive: once([]types.Message{msg("h1", 1), msg("h2", 1)}),
			latency: func(c change) time.Duration {
				if c.secs != 0 {
					return 8 * time.Second // longer than the 5 s give-back timeout
				}
				return time.Millisecond
			},
		}
		q := open(t, f, 30*time.Second, nil)
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), func(context.Context, *queue.Message) {
			time.Sleep(11 * time.Second) // h2's extension has been in flight since 10 s
			cancel()
			time.Sleep(time.Minute)
		})
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		f.mu.Lock()
		defer f.mu.Unlock()
		var h2 []int32
		for _, c := range f.applied {
			if c.handle == "h2" {
				h2 = append(h2, c.secs)
			}
		}
		if len(h2) != 2 || h2[1] != 0 {
			t.Errorf("h2 changes applied %v; want its extension, then made visible", h2)
		}
	})
}
