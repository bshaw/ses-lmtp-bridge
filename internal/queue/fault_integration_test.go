// SPDX-License-Identifier: MIT

//go:build integration

package queue_test

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/emulator"
)

// dropFirst makes the proxy forward the first call of op and then drop its response, so SQS acts on it but
// the client can't tell. Every other request passes. It returns the count of op's calls.
func (qs queues) dropFirst(t *testing.T, op string) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	qs.e.SetFaults(func(r *http.Request) emulator.Fault {
		if emulator.SQSOp(r) != op || n.Add(1) != 1 {
			return emulator.Fault{}
		}
		return emulator.Fault{Action: emulator.DropAfter}
	})
	t.Cleanup(func() { qs.e.SetFaults(nil) })
	return &n
}

// dlqDepth counts the DLQ's messages, waiting up to ten seconds for want of them: the emulator's counts,
// like SQS's, are approximate.
func (qs queues) dlqDepth(t *testing.T, want int) int {
	t.Helper()
	n := 0
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if n = depth(t, qs.c, qs.dlq); n == want {
			break
		}
	}
	return n
}

// A DeleteMessage that took effect but lost its response is retried with the same receipt handle and
// succeeds, so the bridge never treats a finished message as failed (design §3.6).
func TestIntegrationFaultDeleteLostResponse(t *testing.T) {
	t.Parallel()
	qs := emulatorQueues(t, 30*time.Second)
	q := qs.open(t, 1)
	qs.send(t, "m")
	deletes := qs.dropFirst(t, "DeleteMessage")
	run(t, q, func(ctx context.Context, m *queue.Message, stop func()) {
		if err := m.Delete(ctx); err != nil {
			t.Errorf("Delete after a lost response = %v, want nil", err)
		}
		stop()
	})
	if n := deletes.Load(); n < 2 {
		t.Errorf("%d DeleteMessage attempts, want the dropped one and a retry", n)
	}
	if n := depth(t, qs.c, qs.src); n != 0 {
		t.Errorf("source queue holds %d messages, want 0", n)
	}
}

// A DLQ send that took effect but lost its response is sent again: the DLQ gets a duplicate entry, never a
// lost one, as with a crash (design §3.6).
func TestIntegrationFaultSendToDLQLostResponse(t *testing.T) {
	t.Parallel()
	qs := emulatorQueues(t, 30*time.Second)
	q := qs.open(t, 1)
	qs.send(t, "dlq")
	sends := qs.dropFirst(t, "SendMessage")
	run(t, q, func(ctx context.Context, m *queue.Message, stop func()) {
		if err := m.SendToDLQ(ctx, settleEntry); err != nil {
			t.Errorf("SendToDLQ after a lost response = %v, want nil", err)
		}
		if err := m.Delete(ctx); err != nil {
			t.Errorf("Delete: %v", err)
		}
		stop()
	})
	if n := sends.Load(); n != 2 {
		t.Errorf("%d SendMessage attempts, want the dropped one and one retry", n)
	}
	if n := qs.dlqDepth(t, 2); n != 2 {
		t.Errorf("DLQ holds %d messages, want 2: the lost send and its retry", n)
	}
	if n := depth(t, qs.c, qs.src); n != 0 {
		t.Errorf("source queue holds %d messages, want 0", n)
	}
}

// A Release that took effect but lost its response is retried and succeeds: the message comes back after
// the backoff, not the visibility timeout (design §3.1).
func TestIntegrationFaultReleaseLostResponse(t *testing.T) {
	t.Parallel()
	qs := emulatorQueues(t, 30*time.Second)
	q := qs.open(t, 1)
	qs.send(t, "m")
	changes := qs.dropFirst(t, "ChangeMessageVisibility")
	var counts []int
	var times []time.Time
	run(t, q, func(ctx context.Context, m *queue.Message, stop func()) {
		counts = append(counts, m.ReceiveCount)
		times = append(times, time.Now())
		if len(counts) == 1 {
			if err := m.Release(ctx); err != nil {
				t.Errorf("Release after a lost response = %v, want nil", err)
			}
			return
		}
		if err := m.Delete(ctx); err != nil {
			t.Errorf("Delete: %v", err)
		}
		stop()
	})
	if len(counts) != 2 || counts[0] != 1 || counts[1] != 2 {
		t.Errorf("receive counts seen = %v, want [1 2]", counts)
	}
	// Release's backoff is at most BackoffCap (1 s); the visibility timeout alone would take 30 s.
	if len(times) == 2 && times[1].Sub(times[0]) > 10*time.Second {
		t.Errorf("released message came back after %v, want about a second", times[1].Sub(times[0]))
	}
	if n := changes.Load(); n < 2 {
		t.Errorf("%d ChangeMessageVisibility calls, want the dropped one and a retry", n)
	}
}

// A receive whose response is lost is one failed receive, reported and backed off from, since the queue
// turns off the SDK's retries for ReceiveMessage. The message stays hidden until its visibility timeout ends,
// then comes back with a higher receive count: nothing is lost, and the count still bounds the retries
// (design §3.1).
func TestIntegrationFaultReceiveLostResponse(t *testing.T) {
	t.Parallel()
	qs := emulatorQueues(t, queue.MinVisibility)
	qs.send(t, "m")
	receives := qs.dropFirst(t, "ReceiveMessage")
	var mu sync.Mutex
	var failures []awsclient.Class
	q, err := queue.Open(t.Context(), qs.c, queue.Options{
		QueueURL: qs.src, DLQURL: qs.dlq, Concurrency: 1, MaxMessages: 10,
		BackoffCap: time.Second, AWSBackoffCap: time.Second,
		OnError: func(op queue.Op, err error) {
			if op != queue.OpReceive {
				t.Errorf("queue %v: %v", op, err)
				return
			}
			mu.Lock()
			failures = append(failures, awsclient.Classify(err))
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	start := time.Now()
	var counts []int
	run(t, q, func(ctx context.Context, m *queue.Message, stop func()) {
		counts = append(counts, m.ReceiveCount)
		if err := m.Delete(ctx); err != nil {
			t.Errorf("Delete: %v", err)
		}
		stop()
	})
	if len(counts) != 1 || counts[0] != 2 {
		t.Errorf("receive counts seen = %v, want [2]: the lost receive counted once", counts)
	}
	if took := time.Since(start); took < queue.MinVisibility-time.Second {
		t.Errorf("message came back after %v, want at least the %v visibility timeout", took, queue.MinVisibility)
	}
	mu.Lock()
	if len(failures) != 1 || failures[0] != awsclient.ClassNetwork {
		t.Errorf("receive failures reported = %v, want one %v", failures, awsclient.ClassNetwork)
	}
	mu.Unlock()
	if n := receives.Load(); n < 2 {
		t.Errorf("%d ReceiveMessage calls, want the dropped one and more", n)
	}
	if n := depth(t, qs.c, qs.src); n != 0 {
		t.Errorf("source queue holds %d messages, want 0", n)
	}
}
