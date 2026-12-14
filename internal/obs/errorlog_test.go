// SPDX-License-Identifier: MIT

package obs

import (
	"bytes"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/config"
)

func TestErrorLogRate(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	now := t0
	e := errorLog{ctx: t.Context(), l: NewLogger(&b, config.LevelInfo), last: new(atomic.Int64), now: func() time.Time { return now }}
	for _, step := range []struct {
		at   time.Duration
		want int
	}{
		{0, 1},
		{59 * time.Second, 1},
		{time.Minute, 2},
		{time.Minute - time.Hour, 2}, // clock stepped back: suppressed, never a flood
		{2*time.Minute - time.Nanosecond, 2},
		{2 * time.Minute, 3},
	} {
		now = t0.Add(step.at)
		if n, err := e.Write([]byte("http: canary.rcpt@example.net\n")); n == 0 || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
		if got := strings.Count(b.String(), "\n"); got != step.want {
			t.Errorf("at %v: %d lines, want %d", step.at, got, step.want)
		}
	}
	if strings.Contains(b.String(), "canary") {
		t.Errorf("leak:\n%s", b.String())
	}
}
