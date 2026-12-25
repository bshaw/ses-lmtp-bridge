// SPDX-License-Identifier: MIT

package bridge

import (
	"context"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/mailbox"
	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

// kind is what the model makes happen to one recipient.
type kind int

const (
	kindDone    kind = iota // the tag marks it delivered before the first attempt
	kindDeliver             // the LMTP server accepts it
	kindTemp                // refused temporarily once, then accepted
	kindPerm                // always refused permanently
	kindDrop                // unknown to the map, dropped by policy
	kinds
)

// crash is the panic that stands for the process dying.
type crash struct{}

// world is everything outside the process. It outlives a crash, and checks the invariants on every call.
type world struct {
	t      *testing.T
	name   string
	body   string
	kinds  []kind
	addrs  []address.Address
	retain bool
	h8     string

	calls, crashAt int // the process dies at call number crashAt: before its effect, or after it
	after          bool

	tags      []progress.Tag
	delivered []int  // copies each recipient got
	refused   []bool // the temporary refusal has happened
	attempt   []lmtp.Outcome
	gone      bool // the object was deleted
	settled   bool // the SQS message was deleted
	dlq       []queue.DLQEntry
}

func (w *world) errorf(format string, args ...any) {
	w.t.Helper()
	w.t.Errorf("%s: %s", w.name, fmt.Sprintf(format, args...))
}

// call runs one external effect, dying before or after it when it's the chosen one.
func (w *world) call(effect func()) {
	w.calls++
	if w.calls == w.crashAt && !w.after {
		panic(crash{})
	}
	effect()
	if w.calls == w.crashAt {
		panic(crash{})
	}
}

func (w *world) tagged(i int) bool { return progress.Read(w.tags, w.h8, len(w.kinds)).Delivered.Has(i) }

// finished reports whether recipient i needs nothing more: recorded as delivered, or dropped by policy.
func (w *world) finished(i int) bool { return w.kinds[i] == kindDrop || w.tagged(i) }

func (w *world) Get(context.Context, objstore.Ref) (o *objstore.Object, err error) {
	w.call(func() {
		if err = w.missing(); err == nil {
			o = &objstore.Object{Size: int64(len(testBody)), ETag: testETag, Checksummed: true, Body: io.NopCloser(nil)}
		}
	})
	return o, err
}

func (w *world) Head(context.Context, objstore.Ref) (i objstore.Info, err error) {
	w.call(func() { i, err = objstore.Info{Size: 1, ETag: testETag}, w.missing() })
	return i, err
}

func (w *world) Tags(context.Context, objstore.Ref) (tags []progress.Tag, err error) {
	w.call(func() { tags, err = slices.Clone(w.tags), w.missing() })
	return tags, err
}

func (w *world) PutTags(_ context.Context, _ objstore.Ref, tags []progress.Tag) (err error) {
	w.call(func() {
		if err = w.missing(); err != nil {
			return
		}
		before := make([]bool, len(w.kinds))
		for i := range before {
			before[i] = w.tagged(i)
		}
		w.tags = slices.Clone(tags)
		for i := range before {
			if before[i] && !w.tagged(i) {
				w.errorf("a tag write cleared recipient %d", i)
			}
			if w.tagged(i) && w.delivered[i] == 0 {
				w.errorf("recipient %d recorded as delivered without a delivery", i)
			}
		}
		if progress.Read(w.tags, w.h8, len(w.kinds)).Retained {
			w.checkComplete("state tag")
		}
	})
	return err
}

func (w *world) Delete(_ context.Context, _ objstore.Ref, etag string) (err error) {
	w.call(func() {
		if etag != testETag {
			w.errorf("object deletion with ETag %q", etag)
		}
		if err = w.missing(); err == nil {
			w.checkComplete("object deletion")
			w.gone = true
		}
	})
	return err
}

func (w *world) missing() error {
	if w.gone {
		return objstore.ErrNoSuchKey
	}
	return nil
}

func (w *world) checkComplete(what string) {
	for i := range w.kinds {
		if !w.finished(i) {
			w.errorf("%s with recipient %d unfinished", what, i)
		}
	}
}

func (w *world) Deliver(_ context.Context, m lmtp.Message) lmtp.Delivery {
	d := lmtp.Delivery{Recipients: make([]lmtp.Result, len(m.Recipients)), Committed: true}
	w.call(func() {
		for k, r := range m.Recipients {
			i := slices.IndexFunc(w.addrs, r.SameWire)
			if w.tagged(i) {
				w.errorf("recipient %d delivered although its tag says delivered (invariant 3)", i)
			}
			switch {
			case w.kinds[i] == kindPerm:
				d.Recipients[k] = perm(lmtp.ReasonRcptRejected, 550)
			case w.kinds[i] == kindTemp && !w.refused[i]:
				w.refused[i] = true
				d.Recipients[k] = temp(lmtp.ReasonTempReply, 451)
			default:
				w.delivered[i]++
				d.Recipients[k] = lmtp.Result{Outcome: lmtp.Delivered, Stage: lmtp.StageDot, Code: 250}
			}
			w.attempt[i] = d.Recipients[k].Outcome
		}
	})
	return d
}

// modelSettler settles the world's one SQS message.
type modelSettler struct{ w *world }

func (s modelSettler) Release(context.Context) error { s.w.call(func() {}); return nil }

func (s modelSettler) SendToDLQ(_ context.Context, e queue.DLQEntry) error {
	s.w.call(func() {
		s.w.checkNoTemporary("DLQ send")
		for i, n := range s.w.delivered {
			if n > 0 && !s.w.tagged(i) {
				s.w.errorf("DLQ send before recipient %d's delivery was tagged (invariant 2)", i)
			}
		}
		s.w.dlq = append(s.w.dlq, e)
	})
	return nil
}

func (s modelSettler) Delete(context.Context) error {
	s.w.call(func() {
		w := s.w
		w.checkNoTemporary("SQS deletion")
		if len(w.dlq) == 0 {
			w.checkComplete("SQS deletion without a DLQ send")
			if !w.gone && !progress.Read(w.tags, w.h8, len(w.kinds)).Retained {
				w.errorf("SQS deletion before the object was deleted or marked delivered (invariant 2)")
			}
		}
		w.settled = true
	})
	return nil
}

// checkNoTemporary checks invariant 4 for LMTP: the server refused no recipient temporarily in this attempt. AWS
// failures are not modelled; TestAWSErrorsAreTemporary, TestDeleteObjectFailures and TestSettleFailures cover them.
func (w *world) checkNoTemporary(what string) {
	if slices.Contains(w.attempt, lmtp.Temporary) {
		w.errorf("%s after a temporary failure (invariant 4)", what)
	}
}

// run handles the message in a new process until it dies or the handler returns.
func (w *world) run() (died bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(crash); !ok {
				panic(r)
			}
			died = true
		}
	}()
	e := newEnv(w.t, func(e *env) {
		e.cfg.Objects, e.cfg.LMTP = w, w
		e.mbox.Unknown = mailbox.Drop
		if w.retain {
			e.cfg.Completion = config.Retain
		}
	})
	for try := 0; try < 4 && !w.settled; try++ {
		for i := range w.attempt {
			w.attempt[i] = lmtp.Delivered
		}
		e.b.Handle(w.t.Context(), Message{ID: testSQSID, Body: w.body, ReceiveCount: try + 1, Settle: modelSettler{w}})
	}
	return false
}

// checkEnd checks the final state. died says the first process died, and lost that it did so after deleting the
// object but before deleting the SQS message.
func (w *world) checkEnd(died, lost bool) {
	if !w.settled {
		w.errorf("the message was never settled")
	}
	// The new process can't know that the message completed (design §3.4), so it must report object_missing: a
	// false alarm here, but the same state as a real loss.
	if alarm := len(w.dlq) == 1 && w.dlq[0].Reason == reasonObjectMissing; alarm != lost {
		w.errorf("DLQ entries %v, object lost: %v", w.dlq, lost)
	}
	w.checkCopies(died)
	var failed []int
	for i, k := range w.kinds {
		if k == kindPerm {
			failed = append(failed, i)
		}
	}
	if !lost {
		w.checkDLQ(died, failed)
	}
	if len(failed) > 0 && w.gone {
		w.errorf("object deleted with a permanent failure")
	}
	if len(failed) == 0 && w.gone == w.retain {
		w.errorf("object deleted: %v, under retain: %v", w.gone, w.retain)
	}
}

// checkCopies checks what each recipient got. Dying between a delivery and its tag may deliver it a second time
// (design §3.6), never lose it.
func (w *world) checkCopies(died bool) {
	for i, k := range w.kinds {
		want := 1
		if k == kindPerm || k == kindDrop {
			want = 0
		}
		if n := w.delivered[i]; n != want && (!died || want == 0 || n != 2) {
			w.errorf("recipient %d got %d copies, want %d", i, n, want)
		}
	}
}

// checkDLQ checks that the permanent failures, and nothing else, reached the DLQ, once unless a process died.
func (w *world) checkDLQ(died bool, failed []int) {
	if (len(w.dlq) > 0) != (len(failed) > 0) || (len(w.dlq) > 1 && !died) {
		w.errorf("%d DLQ entries for permanent failures %v", len(w.dlq), failed)
	}
	for _, d := range w.dlq {
		if !slices.Equal(d.FailedIndices, failed) || d.Reason != lmtp.ReasonRcptRejected.String() {
			w.errorf("DLQ entry %q for %v, want %v", d.Reason, d.FailedIndices, failed)
		}
	}
}

// newWorld is a message for one recipient of each of ks, before its first attempt.
func newWorld(t *testing.T, ks []kind, retain bool) *world {
	t.Helper()
	names := []string{"alice@example.com", "bob@example.com", "carol@example.com"}
	n := len(ks)
	w := &world{
		t: t, kinds: ks, retain: retain,
		delivered: make([]int, n), refused: make([]bool, n), attempt: make([]lmtp.Outcome, n),
	}
	var done []int
	for i, k := range ks {
		if k == kindDrop {
			names[i] = fmt.Sprintf("unknown%d@example.com", i)
		}
		if k == kindDone {
			done = append(done, i)
			w.delivered[i] = 1
		}
		a, err := address.Parse(names[i])
		if err != nil {
			t.Fatal(err)
		}
		w.addrs = append(w.addrs, a)
	}
	w.body = note{rcpts: names}.body(t)
	w.h8 = digest(t, w.body)
	if len(done) > 0 {
		w.tags = deliveredTags(t, w.body, n, nil, done...)
	}
	return w
}

// play handles the message, with the process dying at call crashAt (0: never) and a second one taking over. It
// returns how many calls there were.
func (w *world) play(crashAt int, after bool) int {
	w.crashAt, w.after = crashAt, after
	w.name = fmt.Sprintf("kinds %v retain %v crash %d after %v", w.kinds, w.retain, crashAt, after)
	died := w.run()
	lost := w.gone && !w.settled
	if died != (crashAt > 0) || (died && w.run()) {
		w.errorf("the process didn't die exactly when it should")
	}
	w.checkEnd(died, lost)
	return w.calls
}

// TestModel is part of the model test of design §10: every combination of recipient states, under both completion
// policies, with the process dying before and after each external call and a new one taking over. It doesn't model
// verdicts or a redrive from the DLQ.
func TestModel(t *testing.T) {
	t.Parallel()
	for combo := range int(kinds * kinds * kinds) {
		c := kind(combo)
		ks := []kind{c % kinds, c / kinds % kinds, c / kinds / kinds}
		for _, retain := range []bool{false, true} {
			// A subtest each, so that its bridges are checked and freed when it ends.
			t.Run(fmt.Sprintf("%v/retain=%v", ks, retain), func(t *testing.T) {
				t.Parallel()
				calls := newWorld(t, ks, retain).play(0, false)
				for crashAt := 1; crashAt <= calls; crashAt++ {
					newWorld(t, ks, retain).play(crashAt, false)
					newWorld(t, ks, retain).play(crashAt, true)
				}
			})
		}
	}
}
