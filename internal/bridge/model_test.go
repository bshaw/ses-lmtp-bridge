// SPDX-License-Identifier: MIT

package bridge

import (
	"context"
	"fmt"
	"io"
	"slices"
	"testing"
	"time"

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
	kindPerm                // refused permanently until the cause is fixed
	kindDrop                // unknown to the map, dropped by policy
	kinds
)

// verdict is what SES said about the whole message, and the policy for it.
type verdict int

const (
	verdictPass      verdict = iota
	verdictVirusDLQ          // sent to the DLQ until the policy is changed to deliver
	verdictSpamDLQ           // the same, for spam
	verdictVirusDrop         // every recipient dropped by policy
	verdicts
)

// stage is how far the operator has got with the DLQ.
type stage int

const (
	stageFirst    stage = iota // the original message
	stageRedriven              // redriven with nothing fixed, so it must reach the DLQ again
	stageFixed                 // redriven after the cause was fixed
)

// sqsMessage is a message in the source queue.
type sqsMessage struct {
	id        string
	redriveBy time.Time
	sent      bool // a copy went to the DLQ
}

// crash is the panic that stands for the process dying.
type crash struct{}

// world is everything outside the process. It outlives a crash, and checks the invariants on every call.
type world struct {
	t       *testing.T
	name    string
	body    string
	kinds   []kind
	addrs   []address.Address
	verdict verdict
	retain  bool
	h8      string

	calls, crashAt int // the process dies at call number crashAt: before its effect, or after it
	after          bool
	died           bool
	lost           bool  // it died after deleting the object but before deleting the SQS message
	extra          []int // copies each recipient may get again: it died between the delivery and its tag
	extraDLQ       int   // the same for the DLQ entry: it died between the send and the SQS deletion

	tags      []progress.Tag
	delivered []int  // copies each recipient got
	refused   []bool // the temporary refusal has happened
	attempt   []lmtp.Outcome
	gone      bool         // the object was deleted
	queue     []sqsMessage // the source queue; the first one is being handled
	dlq       []queue.DLQEntry
	stage     stage
	redriven  int // messages redriven so far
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

func (w *world) retained() bool { return progress.Read(w.tags, w.h8, len(w.kinds)).Retained }

// dropped reports whether policy drops recipient i, unless it was delivered before.
func (w *world) dropped(i int) bool { return w.kinds[i] == kindDrop || w.verdict == verdictVirusDrop }

// finished reports whether recipient i needs nothing more: recorded as delivered, or dropped by policy.
func (w *world) finished(i int) bool { return w.dropped(i) || w.tagged(i) }

// deadLettered reports whether the verdict sends the whole message to the DLQ.
func (w *world) deadLettered() bool {
	return w.stage != stageFixed && (w.verdict == verdictVirusDLQ || w.verdict == verdictSpamDLQ)
}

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
		if w.retained() {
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
	if w.deadLettered() {
		w.errorf("%s although the verdict sends the message to the DLQ", what)
	}
	for i := range w.kinds {
		if !w.finished(i) {
			w.errorf("%s with recipient %d unfinished", what, i)
		}
	}
}

func (w *world) Deliver(_ context.Context, m lmtp.Message) lmtp.Delivery {
	d := lmtp.Delivery{Recipients: make([]lmtp.Result, len(m.Recipients)), Committed: true}
	w.call(func() {
		if w.deadLettered() || w.verdict == verdictVirusDrop {
			w.errorf("delivery against the verdict policy")
		}
		for k, r := range m.Recipients {
			i := slices.IndexFunc(w.addrs, r.SameWire)
			if w.tagged(i) {
				w.errorf("recipient %d delivered although its tag says delivered (invariant 3)", i)
			}
			switch {
			case w.kinds[i] == kindPerm && w.stage != stageFixed:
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

// modelSettler settles the first message in the world's source queue.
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
		// From mail.timestamp every time: a redrive must not push the deadline past the object's expiry (design §3.10).
		if want := testReceived.Add(testWindow); !e.RedriveBy.Equal(want) {
			s.w.errorf("DLQ entry with redrive deadline %v, want %v", e.RedriveBy, want)
		}
		s.w.dlq = append(s.w.dlq, e)
		s.w.queue[0].sent = true
	})
	return nil
}

func (s modelSettler) Delete(context.Context) error {
	s.w.call(func() {
		w := s.w
		w.checkNoTemporary("SQS deletion")
		if !w.queue[0].sent {
			w.checkComplete("SQS deletion without a DLQ send")
			if !w.gone && !w.retained() {
				w.errorf("SQS deletion before the object was deleted or marked delivered (invariant 2)")
			}
		}
		w.queue = w.queue[1:]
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

// run is one process. It handles messages, and the operator redrives the DLQ, until the process dies (died), has to
// restart for a new verdict policy, or nothing is left to do (done).
func (w *world) run() (done, died bool) {
	e := buildEnv(w.t, w.configure)
	defer func() {
		e.checkPrivacy()
		if r := recover(); r != nil {
			if _, ok := r.(crash); !ok {
				panic(r)
			}
			died = true
		}
	}()
	for {
		w.drain(e.b)
		w.checkDrained()
		if len(w.dlq) == 0 || w.stage == stageFixed {
			return true, false
		}
		restart := w.stage == stageRedriven && w.deadLettered()
		w.redrive()
		if restart {
			return false, false
		}
	}
}

// configure sets the fakes and the policies of a new process.
func (w *world) configure(e *env) {
	e.cfg.Objects, e.cfg.LMTP = w, w
	e.mbox.Unknown = mailbox.Drop
	if w.retain {
		e.cfg.Completion = config.Retain
	}
	e.cfg.Virus, e.cfg.Spam = config.Deliver, config.Deliver
	switch {
	case w.verdict == verdictVirusDrop:
		e.cfg.Virus = config.Drop
	case w.deadLettered() && w.verdict == verdictVirusDLQ:
		e.cfg.Virus = config.DeadLetter
	case w.deadLettered():
		e.cfg.Spam = config.DeadLetter
	}
}

// drain handles the source queue's messages until each is settled.
func (w *world) drain(b *Bridge) {
	for len(w.queue) > 0 {
		m, left := w.queue[0], len(w.queue)
		for try := 1; len(w.queue) == left; try++ {
			if try > 4 {
				w.errorf("message %s was never settled", m.id)
				w.queue = nil
				return
			}
			for i := range w.attempt {
				w.attempt[i] = lmtp.Delivered
			}
			b.Handle(w.t.Context(), Message{
				ID: m.id, Body: w.body, ReceiveCount: try, RedriveBy: m.redriveBy, Settle: modelSettler{w},
			})
		}
	}
}

// redrive moves every DLQ message back to the source queue, under a new message ID as SQS does. The first time
// nothing has been fixed; the second time everything has.
func (w *world) redrive() {
	w.stage++
	for _, d := range w.dlq {
		w.redriven++
		w.queue = append(w.queue, sqsMessage{id: fmt.Sprintf("redriven-%d", w.redriven), redriveBy: d.RedriveBy})
	}
	w.dlq = nil
}

// wantDLQ returns the reason and indices the DLQ entries must have at this stage, or no reason for no entry.
func (w *world) wantDLQ() (reason string, failed []int) {
	var all, refused []int
	for i, k := range w.kinds {
		all = append(all, i)
		if k == kindPerm {
			refused = append(refused, i)
		}
	}
	switch {
	case w.lost:
		// The new process can't know that the message completed (design §3.4), so it must report object_missing:
		// a false alarm here, but the same state as a real loss.
		return reasonObjectMissing, all
	case w.deadLettered() && w.verdict == verdictVirusDLQ:
		return reasonVirus, nil
	case w.deadLettered():
		return reasonSpam, nil
	case w.stage == stageFixed || w.verdict == verdictVirusDrop || len(refused) == 0:
		return "", nil
	}
	return lmtp.ReasonRcptRejected.String(), refused
}

// checkDrained checks the state once the source queue is empty.
func (w *world) checkDrained() {
	reason, failed := w.wantDLQ()
	want := 0
	if reason != "" {
		want = 1 + w.extraDLQ
	}
	if n := len(w.dlq); n != want {
		w.errorf("stage %d: %d DLQ entries, want %d with reason %q", w.stage, n, want, reason)
	}
	for _, d := range w.dlq {
		if d.Reason != reason || !slices.Equal(d.FailedIndices, failed) {
			w.errorf("stage %d: DLQ entry %q for %v, want %q for %v", w.stage, d.Reason, d.FailedIndices, reason, failed)
		}
	}
	w.checkCopies()
	if reason != "" && !w.lost {
		if w.gone || w.retained() {
			w.errorf("stage %d: object deleted or marked delivered with the message in the DLQ", w.stage)
		}
		return
	}
	if w.gone == w.retain || w.retained() != w.retain {
		w.errorf("object deleted: %v, marked delivered: %v, under retain: %v", w.gone, w.retained(), w.retain)
	}
}

// checkCopies checks what each recipient has got by this stage. Dying between a delivery and its tag may deliver it a
// second time (design §3.6), never lose it.
func (w *world) checkCopies() {
	for i, k := range w.kinds {
		want := 1
		if k != kindDone && (w.dropped(i) || w.deadLettered() || k == kindPerm && w.stage != stageFixed) {
			want = 0
		}
		if n := w.delivered[i]; n != want+w.extra[i] {
			w.errorf("recipient %d got %d copies, want %d", i, n, want+w.extra[i])
		}
	}
}

// newWorld is a message for one recipient of each of ks, before its first attempt.
func newWorld(t *testing.T, ks []kind, v verdict, retain bool) *world {
	t.Helper()
	names := []string{"alice@example.com", "bob@example.com", "carol@example.com"}
	n := len(ks)
	w := &world{
		t: t, kinds: ks, verdict: v, retain: retain, queue: []sqsMessage{{id: testSQSID}},
		delivered: make([]int, n), extra: make([]int, n), refused: make([]bool, n), attempt: make([]lmtp.Outcome, n),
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
	msg := note{rcpts: names}
	switch v {
	case verdictVirusDLQ, verdictVirusDrop:
		msg.virus = "FAIL"
	case verdictSpamDLQ:
		msg.spam = "FAIL"
	case verdictPass, verdicts:
	}
	w.body = msg.body(t)
	w.h8 = digest(t, w.body)
	if len(done) > 0 {
		w.tags = deliveredTags(t, w.body, n, nil, done...)
	}
	return w
}

// crashed records what the process left half done when it died, which is all that may happen twice (design §3.6).
func (w *world) crashed() {
	w.died = true
	for i, n := range w.delivered {
		if n > 0 && !w.tagged(i) {
			w.extra[i] = 1
		}
	}
	if len(w.queue) > 0 {
		w.lost = w.gone
		if w.queue[0].sent {
			w.extraDLQ = 1
		}
	}
}

// play handles the message and its redrives, with the process dying at call crashAt (0: never) and a new one taking
// over. It returns how many calls there were.
func (w *world) play(crashAt int, after bool) int {
	w.crashAt, w.after = crashAt, after
	w.name = fmt.Sprintf("kinds %v verdict %v retain %v crash %d after %v", w.kinds, w.verdict, w.retain, crashAt, after)
	for {
		done, died := w.run()
		if died {
			w.crashed()
		}
		if done {
			break
		}
	}
	if w.died != (crashAt > 0) {
		w.errorf("the process didn't die exactly when it should")
	}
	return w.calls
}

// TestModel is the model test of design §10: every combination of recipient states and verdict policies, under both
// completion policies, with the process dying before and after each external call and a new one taking over. What
// reaches the DLQ is redriven twice: with nothing fixed, then with the cause fixed. Without a verdict every ordering
// of the recipients is tried too.
func TestModel(t *testing.T) {
	t.Parallel()
	for combo := range int(kinds * kinds * kinds) {
		c := kind(combo)
		ks := []kind{c % kinds, c / kinds % kinds, c / kinds / kinds}
		for v := range verdicts {
			if v != verdictPass && !slices.IsSorted(ks) {
				continue // A verdict covers the whole message, so the other orderings would add only time.
			}
			for _, retain := range []bool{false, true} {
				t.Run(fmt.Sprintf("%v/verdict=%d/retain=%v", ks, v, retain), func(t *testing.T) {
					t.Parallel()
					calls := newWorld(t, ks, v, retain).play(0, false)
					for crashAt := 1; crashAt <= calls && !t.Failed(); crashAt++ {
						newWorld(t, ks, v, retain).play(crashAt, false)
						newWorld(t, ks, v, retain).play(crashAt, true)
					}
				})
			}
		}
	}
}
