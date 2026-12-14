// SPDX-License-Identifier: MIT

package queue_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

// TestBackoffHighReceiveCount checks that a message on its 35th to 40th receive must still back off up to the cap
// (design §3.1, §9 case 4), not retry at once because 1 s × 2^(n−1) overflowed.
func TestBackoffHighReceiveCount(t *testing.T) {
	t.Parallel()
	for n := 30; n <= 45; n++ {
		var top time.Duration
		for range 200 {
			d := queue.Backoff(n, 15*time.Minute)
			if d < 0 || d > 15*time.Minute {
				t.Fatalf("Backoff(%d) = %v", n, d)
			}
			top = max(top, d)
		}
		if top < time.Minute {
			t.Errorf("Backoff(%d, 15m) never exceeded %v in 200 tries; want the whole range up to the cap", n, top)
		}
	}
}

// TestReceiveErrorsNeverHotLoop checks that the poll loop's wait after the kth consecutive failure is at least half
// a second for every k (design §3.1: "so they never hot-loop").
func TestReceiveErrorsNeverHotLoop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var at []time.Time
		f := &fakeAPI{receive: func(context.Context, int) ([]types.Message, error) {
			at = append(at, time.Now())
			return nil, apiError("ThrottlingException")
		}}
		q := open(t, f, time.Minute, nil)
		ctx, cancel := context.WithCancel(t.Context())
		go q.Run(ctx, t.Context(), nil)
		time.Sleep(time.Hour)
		cancel()
		synctest.Wait()
		for i := 1; i < len(at); i++ {
			if d := at[i].Sub(at[i-1]); d < 500*time.Millisecond {
				t.Errorf("wait after failure %d = %v; want at least 500ms", i, d)
			}
		}
	})
}
