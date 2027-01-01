// SPDX-License-Identifier: MIT

package bridge

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
)

// hungTags is an object whose tag read number hangAt gets no answer: like the SDK's, it fails only when its
// context ends.
type hungTags struct {
	*fakeObjects
	hangAt, calls int
}

func (h *hungTags) Tags(ctx context.Context, r objstore.Ref) ([]progress.Tag, error) {
	if h.calls++; h.calls == h.hangAt {
		h.rec.add("hang")
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return h.fakeObjects.Tags(ctx, r)
}

// TestHungTagReads checks that an S3 call with no answer can't hold the object's lock and a worker past
// RecordTimeout (design §3.6 step 2), before the delivery or while recording it, and that a later attempt then
// completes. A lost bound is a synctest deadlock.
func TestHungTagReads(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		hangAt int
		ops    []string
	}{
		"before the delivery": {1, []string{"hang", "release"}},
		// Recording used up the whole settle context, so SQS refuses the release too: the message reappears by itself.
		"while recording": {2, []string{"tags", "get", "deliver", "hang", "release!"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t, func(e *env) { e.cfg.Objects = &hungTags{fakeObjects: e.obj, hangAt: tc.hangAt} })
				start := time.Now()
				s := e.handle(note{}.body(t))
				if d := time.Since(start); d != e.cfg.RecordTimeout {
					t.Errorf("held the lock for %v, want %v", d, e.cfg.RecordTimeout)
				}
				if len(s.dlq()) != 0 || e.obj.missing {
					t.Error("settled as final")
				}
				e.wantOps(tc.ops...)
				e.handle(note{}.body(t))
				if !e.obj.missing {
					t.Error("not completed by the next attempt")
				}
			})
		})
	}
}
