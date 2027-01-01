// SPDX-License-Identifier: MIT

// Package bridge is the per-message state machine (design §3.2, §3.6): it parses a notification, applies the
// verdict and unknown-recipient policies, reads the progress tag, delivers the remaining recipients over LMTP
// and records the outcome. It is the only place the acknowledgement ordering lives (invariant 2):
//
//	delivered → tag → (DLQ remainder, only when nothing is temporarily failed) → complete → delete SQS message
//
// Nothing here logs an address, a header, message bytes or reply text (invariant 1): logs carry IDs, counts,
// indices, codes and error classes only, and AWS errors are reduced to awsclient's class, code and status.
package bridge

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/mailbox"
	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
	"github.com/bshaw/ses-lmtp-bridge/internal/sesnotify"
)

// Objects is the part of *objstore.Store the bridge uses.
type Objects interface {
	Get(ctx context.Context, r objstore.Ref) (*objstore.Object, error)
	Head(ctx context.Context, r objstore.Ref) (objstore.Info, error)
	Tags(ctx context.Context, r objstore.Ref) ([]progress.Tag, error)
	PutTags(ctx context.Context, r objstore.Ref, tags []progress.Tag) error
	Delete(ctx context.Context, r objstore.Ref, etag string) error
}

// Deliverer is the part of *lmtp.Client the bridge uses.
type Deliverer interface {
	Deliver(ctx context.Context, m lmtp.Message) lmtp.Delivery
}

// Resolver is the part of *mailbox.Map the bridge uses.
type Resolver interface {
	Resolve(rs []mailbox.Recipient) mailbox.Plan
}

// Settler settles a received SQS message; *queue.Message is one.
type Settler interface {
	Delete(ctx context.Context) error
	Release(ctx context.Context) error
	SendToDLQ(ctx context.Context, e queue.DLQEntry) error
}

// Message is a received SQS message.
type Message struct {
	ID, Body     string
	ReceiveCount int
	SentAt       time.Time
	RedriveBy    time.Time
	Settle       Settler
}

// FromQueue adapts a message from the queue's poll loop.
func FromQueue(m *queue.Message) Message {
	return Message{
		ID: m.ID, Body: m.Body, ReceiveCount: m.ReceiveCount, SentAt: m.SentAt, RedriveBy: m.RedriveBy,
		Settle: m,
	}
}

// Config configures a Bridge. Every field is required unless it says otherwise.
type Config struct {
	Objects Objects
	LMTP    Deliverer
	Map     Resolver

	Filter          sesnotify.Filter
	Completion      config.Completion
	Virus, Spam     config.VerdictAction
	TraceHeader     bool
	MaxMessageBytes int64
	LRUSize         int
	// RecordTimeout bounds recording the outcome and settling the message, on a context detached from the
	// handler's (design §3.6 step 2): POST_DOT_TIMEOUT less the LMTP client's own post-"." reply timeout.
	RecordTimeout time.Duration
	// RedriveWindow is S3_LIFECYCLE_DAYS less the retry horizon H and 2 days (queue.Report.RedriveWindow):
	// a message the bridge sends to the DLQ carries bridge_redrive_by = mail.timestamp + RedriveWindow
	// (design §3.10).
	RedriveWindow time.Duration

	Metrics *Metrics
	Log     *obs.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// ErrConfig is an incomplete Config.
var ErrConfig = errors.New("bridge: incomplete configuration")

// Bridge handles messages. It's safe for concurrent use.
type Bridge struct {
	cfg    Config
	now    func() time.Time
	memory *memory
	locks  *locks
}

// New checks cfg and returns a Bridge.
func New(cfg Config) (*Bridge, error) {
	if cfg.Objects == nil || cfg.LMTP == nil || cfg.Map == nil || cfg.Metrics == nil ||
		cfg.Completion == 0 || cfg.Virus == 0 || cfg.Spam == 0 ||
		cfg.MaxMessageBytes <= 0 || cfg.LRUSize <= 0 || cfg.RecordTimeout <= 0 || cfg.RedriveWindow <= 0 {
		return nil, ErrConfig
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Bridge{cfg: cfg, now: now, memory: newMemory(cfg.LRUSize, cfg.Metrics.evicted), locks: newLocks()}, nil
}

// Handle processes one message and settles it: deleted, sent to the DLQ and deleted, or released for a
// retry. ctx is the queue handler's context: its end (shutdown, or a heartbeat that can no longer keep the
// message hidden) aborts the delivery before the final ".", never after it.
func (b *Bridge) Handle(ctx context.Context, m Message) {
	b.cfg.Metrics.received.Inc()
	a := &attempt{b: b, m: m, log: b.cfg.Log.With(obs.Token("sqs_message_id", m.ID))}
	a.arrival(ctx)
	a.run(ctx)
}

// state is one recipient index's state in an attempt (design §3.4).
type state uint8

const (
	statePending   state = iota // not decided yet; still pending at the end, it counts as temporary
	stateDone                   // the progress tag marked it delivered before this attempt
	stateDelivered              // delivered in this attempt (directly or by dedupe)
	stateDropped                // dropped by policy
	statePerm                   // a permanent failure
	stateTemp                   // a temporary failure
)

// attempt is one message's processing.
type attempt struct {
	b   *Bridge
	m   Message
	log *obs.Logger

	n        sesnotify.Notification
	received time.Time // mail.timestamp, also of a rejected notification; zero when unknown
	ref      objstore.Ref
	h8       string
	states   []state
	why      []string // the reason of each statePerm index
	etag     string   // from the GetObject or HeadObject read made before the final tag read
}

// arrival records the message's age, receive count and redrive deadline.
func (a *attempt) arrival(ctx context.Context) {
	mt, now := a.b.cfg.Metrics, a.b.now()
	if a.m.ReceiveCount > 0 {
		mt.receiveCount.Observe(float64(a.m.ReceiveCount))
	}
	if !a.m.SentAt.IsZero() {
		age := now.Sub(a.m.SentAt)
		if age < 0 { // §9 case 44: clock skew
			a.log.Debug(ctx, "negative message age, check the clock (NTP)", obs.Duration("age", age))
			age = 0
		}
		mt.age.Observe(age.Seconds())
	}
	if !a.m.RedriveBy.IsZero() && now.After(a.m.RedriveBy) {
		mt.redrivePassed.Inc()
		a.log.Warn(ctx, "redriven message is past its redrive deadline", obs.Time("redrive_by", a.m.RedriveBy))
	}
}

func (a *attempt) run(ctx context.Context) {
	parsed, err := sesnotify.Parse(a.m.Body, a.b.cfg.Filter)
	if err != nil {
		e := queue.DLQEntry{Reason: sesnotify.ReasonBadNotification.String()}
		if pe, ok := errors.AsType[*sesnotify.Error](err); ok {
			e.Reason, e.SESMessageID = pe.Reason.String(), pe.SESMessageID
			a.received = pe.Received
		}
		a.log.Warn(ctx, "notification rejected",
			withToken([]obs.Attr{obs.Token("reason", e.Reason)}, "ses_message_id", e.SESMessageID)...)
		a.deadLetter(ctx, e)
		return
	}
	switch parsed.Kind {
	case sesnotify.KindSubscription:
		a.log.Info(ctx, "SNS subscription confirmation deleted, not followed")
		a.discard(ctx, outcomeConfirmation)
		return
	case sesnotify.KindSetup:
		a.log.Info(ctx, "SES setup notification deleted, it carries no mail")
		a.discard(ctx, outcomeSetup)
		return
	case sesnotify.KindNotification:
	}
	a.n = parsed.Notification
	a.received = a.n.Received
	a.log = a.log.With(obs.Token("ses_message_id", a.n.SESMessageID))
	a.ref = objstore.Ref{Bucket: a.n.Bucket, Key: a.n.Key}
	a.h8 = a.n.Digest()
	a.states = make([]state, len(a.n.Recipients))
	a.why = make([]string, len(a.n.Recipients))

	drop, reason := a.verdicts(ctx)
	if reason != "" {
		a.deadLetter(ctx, a.entry(reason, nil))
		return
	}
	unlock := a.b.locks.lock(a.ref)
	defer unlock()
	a.process(ctx, drop)
}

// discard deletes a message that carries no mail and counts it as outcome. It touches no object.
func (a *attempt) discard(ctx context.Context, outcome string) {
	ctx, cancel := a.settleCtx(ctx)
	defer cancel()
	if a.deleteMessage(ctx) {
		a.b.cfg.Metrics.finished.Inc(outcome)
	}
}

// settleCtx returns a context for recording and settling, detached from the handler's so that shutdown
// can't cut it short (design §3.6 step 2), and bounded by RecordTimeout.
func (a *attempt) settleCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), a.b.cfg.RecordTimeout)
}

// verdicts applies the verdict policy (design §3.8). The virus verdict is checked first: drop reports
// that every index is dropped by policy, and a non-empty reason sends the whole message to the DLQ.
func (a *attempt) verdicts(ctx context.Context) (drop bool, reason string) {
	mt := a.b.cfg.Metrics
	mt.verdicts.Inc("spam", a.n.Spam.String())
	mt.verdicts.Inc("virus", a.n.Virus.String())
	if a.n.Virus == sesnotify.VerdictFail {
		switch a.b.cfg.Virus {
		case config.DeadLetter:
			return false, reasonVirus
		case config.Drop:
			a.log.Warn(ctx, "virus verdict FAIL, message dropped by policy")
			return true, ""
		case config.Deliver:
		}
	}
	if a.n.Spam == sesnotify.VerdictFail && a.b.cfg.Spam == config.DeadLetter {
		return false, reasonSpam
	}
	return false, ""
}

// process runs design §3.2 steps 3 to 8 under the object's lock.
func (a *attempt) process(ctx context.Context, drop bool) {
	// Bounded on its own, so a stalled connection can't hold the object lock (and a worker) until the
	// heartbeat gives up at SQS's 12-hour limit.
	tctx, cancel := context.WithTimeout(ctx, a.b.cfg.RecordTimeout)
	tags, err := a.b.cfg.Objects.Tags(tctx, a.ref)
	cancel()
	if err != nil {
		a.objectError(ctx, opGetTags, err)
		return
	}
	prog := progress.Read(tags, a.h8, len(a.n.Recipients))
	if prog.Conflict {
		ctx, cancel := a.settleCtx(ctx)
		defer cancel()
		a.conflict(ctx, tags)
		return
	}
	if prog.Unreadable {
		a.unreadable(ctx)
	}
	pending := a.classify(prog, drop)
	var targets []mailbox.Target
	if len(pending) > 0 {
		plan := a.b.cfg.Map.Resolve(pending)
		if plan.Reject {
			a.rejectUnknown(ctx, pending, plan)
			return
		}
		a.resolved(ctx, pending, plan)
		targets = plan.Targets
	}
	if !a.roomForTags(ctx, tags, targets) {
		return
	}
	if len(targets) > 0 && !a.deliver(ctx, targets) {
		return
	}
	a.finish(ctx)
}

// resolved records the mailbox map's decision for each pending recipient.
func (a *attempt) resolved(ctx context.Context, pending []mailbox.Recipient, plan mailbox.Plan) {
	for k, res := range plan.Results {
		i := pending[k].Index
		switch res.Status {
		case mailbox.Deliver: // decided by the delivery
		case mailbox.Unknown:
			a.perm(i, reasonUnknownRecipient)
		case mailbox.Dropped:
			a.states[i] = stateDropped
			a.log.Warn(ctx, "unknown recipient dropped by policy", obs.Int("index", int64(i)))
		case mailbox.DetailTooLong:
			a.perm(i, reasonBadRecipient)
		case mailbox.Withheld: // only with Reject; left pending, so temporary if it ever got here
		}
	}
}

// rejectUnknown sends the whole message to the DLQ under the dlq unknown-recipient policy (design §3.3).
func (a *attempt) rejectUnknown(ctx context.Context, pending []mailbox.Recipient, plan mailbox.Plan) {
	var unknown []int
	for k, res := range plan.Results {
		if res.Status == mailbox.Unknown {
			unknown = append(unknown, pending[k].Index)
		}
	}
	a.deadLetter(ctx, a.entry(reasonUnknownRecipient, unknown))
}

func (a *attempt) perm(i int, reason string) {
	a.states[i], a.why[i] = statePerm, reason
}

// setTargets gives every index of every target state s, with reason for statePerm.
func (a *attempt) setTargets(targets []mailbox.Target, s state, reason string) {
	for _, t := range targets {
		for _, i := range t.Indices {
			a.states[i], a.why[i] = s, reason
		}
	}
}

// deliver fetches the object and delivers it to targets (design §3.2 steps 6 and 7). It returns false when
// the message has already been settled.
func (a *attempt) deliver(ctx context.Context, targets []mailbox.Target) bool {
	obj, err := a.b.cfg.Objects.Get(ctx, a.ref)
	switch {
	case errors.Is(err, objstore.ErrEncrypted):
		a.log.Error(ctx, "object is client-side encrypted, which is unsupported")
		a.setTargets(targets, statePerm, reasonEncrypted)
		return true
	case err != nil:
		if errors.Is(err, objstore.ErrNoSuchKey) {
			a.noSuchKey(ctx)
			return false
		}
		a.awsError(ctx, opGetObject, err)
		a.setTargets(targets, stateTemp, "")
		return true
	}
	defer func() { _ = obj.Body.Close() }()
	a.etag = obj.ETag
	mt := a.b.cfg.Metrics
	mt.size.Observe(float64(obj.Size))
	switch {
	case obj.Size == 0:
		a.setTargets(targets, statePerm, reasonBadObject)
		return true
	case obj.Size > a.b.cfg.MaxMessageBytes:
		a.log.Warn(ctx, "object larger than MAX_MESSAGE_BYTES", obs.Int("size", obj.Size))
		a.setTargets(targets, statePerm, reasonTooLarge)
		return true
	}
	if !obj.Checksummed {
		mt.unvalidated.Inc()
	}
	size := obj.Size
	if e, ok := a.b.memory.get(a.ref); ok && e.exactSize > 0 {
		size = e.exactSize
	}
	msg := lmtp.Message{Sender: a.n.Sender, Body: obj.Body, BodySize: size}
	for _, t := range targets {
		msg.Recipients = append(msg.Recipients, t.Address)
	}
	if a.b.cfg.TraceHeader {
		msg.TraceID = a.n.SESMessageID
	}
	start := a.b.now()
	d := a.b.cfg.LMTP.Deliver(ctx, msg)
	mt.duration.Observe(a.b.now().Sub(start).Seconds())
	mt.group(d.Group)
	a.delivered(ctx, targets, d)
	return true
}

// delivered records the LMTP results of targets.
func (a *attempt) delivered(ctx context.Context, targets []mailbox.Target, d lmtp.Delivery) {
	mt := a.b.cfg.Metrics
	if d.MeasuredSize > 0 {
		a.b.memory.update(a.ref, func(e *entry) { e.exactSize = d.MeasuredSize })
		a.log.Info(ctx, "body larger than declared, measured for the next attempt",
			obs.Int("size", d.MeasuredSize))
	}
	if e, ok := errors.AsType[*lmtp.Error](d.Err); ok {
		mt.lmtpFailures.Inc(e.Stage.String(), e.Reason.String())
		a.log.Warn(ctx, "LMTP transaction ended early", withToken([]obs.Attr{
			obs.Token("stage", e.Stage.String()), obs.Token("reason", e.Reason.String()),
			obs.Int("code", int64(e.Code)), obs.Bool("committed", d.Committed),
		}, "enhanced", e.Enhanced.String())...)
	}
	some := false
	for k, t := range targets {
		r := d.Recipients[k]
		switch r.Outcome {
		case lmtp.Delivered:
			some = true
			a.setTargets(t1(t), stateDelivered, "")
			for range t.Indices[1:] {
				mt.recipients.Inc(resultDeduped)
			}
		case lmtp.Permanent:
			a.setTargets(t1(t), statePerm, r.Reason.String())
		case lmtp.Temporary:
			a.setTargets(t1(t), stateTemp, "")
		}
		if r.Outcome != lmtp.Delivered {
			a.log.Info(ctx, "recipient not delivered", withToken([]obs.Attr{
				obs.Int("index", int64(t.Indices[0])), obs.Token("outcome", r.Outcome.String()),
				obs.Token("reason", r.Reason.String()), obs.Token("stage", r.Stage.String()),
				obs.Int("code", int64(r.Code)),
			}, "enhanced", r.Enhanced.String())...)
		}
	}
	if some {
		mt.lastDelivery.Set(float64(a.b.now().Unix()))
	}
}

func t1(t mailbox.Target) []mailbox.Target { return []mailbox.Target{t} }

// finish records the outcome in the order of design §3.6 step 3, on a detached context.
func (a *attempt) finish(ctx context.Context) {
	ctx, cancel := a.settleCtx(ctx)
	defer cancel()
	newly, _ := progress.NewSet(len(a.states))
	var temp, perm bool
	for i, s := range a.states {
		switch s {
		case stateDelivered:
			newly.Add(i)
		case statePending, stateTemp:
			a.states[i], temp = stateTemp, true
		case statePerm:
			perm = true
		case stateDone, stateDropped:
		}
	}
	a.count()
	switch {
	case temp:
		if newly.Count() > 0 {
			if _, ok := a.writeTags(ctx, newly, false); !ok {
				return
			}
		}
		a.release(ctx)
	case perm:
		if newly.Count() > 0 {
			if _, ok := a.writeTags(ctx, newly, false); !ok {
				return
			}
		}
		a.deadLetterCtx(ctx, a.remainder())
	default:
		a.complete(ctx, newly)
	}
}

// count adds the attempt's per-index results to the recipients metric. Indices the tag already marked
// delivered aren't counted again; dedupe was counted when the delivery was recorded.
func (a *attempt) count() {
	mt := a.b.cfg.Metrics
	for _, s := range a.states {
		switch s {
		case stateDelivered:
			mt.recipients.Inc(resultDelivered)
		case stateTemp:
			mt.recipients.Inc(resultTemp)
		case statePerm:
			mt.recipients.Inc(resultPerm)
		case stateDropped:
			mt.recipients.Inc(resultDropped)
		case stateDone, statePending:
		}
	}
}

// remainder is the DLQ entry for the permanently failed indices: the reason of the first one.
func (a *attempt) remainder() queue.DLQEntry {
	var failed []int
	for i, s := range a.states {
		if s == statePerm {
			failed = append(failed, i)
		}
	}
	return a.entry(a.why[failed[0]], failed)
}

func (a *attempt) entry(reason string, failed []int) queue.DLQEntry {
	return queue.DLQEntry{Reason: reason, SESMessageID: a.n.SESMessageID, FailedIndices: failed}
}

// writeTags records the indices in newly as delivered: a fresh tag read, a merge and, when there's anything
// to record, a write (design §3.4). It returns what the fresh read says, or false when the message has been
// settled (released, or handled by the NoSuchKey or conflict rule).
//
// final marks the read the completion decision rests on (design §3.7). Under retain, that write adds the
// state tag. It also checks that the fresh read still marks delivered every index the first read did: if
// not, the object was replaced since (the ETag, read after the first tag read, may be the new object's), so
// nothing is written and the message is retried instead of completed.
func (a *attempt) writeTags(ctx context.Context, newly progress.Set, final bool) (progress.Progress, bool) {
	cur, err := a.b.cfg.Objects.Tags(ctx, a.ref)
	if err != nil {
		a.recordError(ctx, opGetTags, err, newly)
		return progress.Progress{}, false
	}
	prog := progress.Read(cur, a.h8, newly.Len())
	if prog.Conflict {
		a.conflict(ctx, cur)
		return prog, false
	}
	if final && a.replaced(prog) {
		// The deliveries may have come from the old object, so nothing is written to the new one: a retry
		// risks a duplicate, never a loss (design §3.6).
		a.log.Warn(ctx, "object changed since it was first read; not completed, retried")
		a.unrecorded(ctx, newly)
		return prog, false
	}
	stateTag := final && a.b.cfg.Completion == config.Retain
	// Nothing new to record (a duplicate, or every index dropped) needs no write, only the fresh read.
	if newly.Count() > 0 || stateTag {
		tags, merged, err := progress.Merge(cur, a.h8, newly, progress.MergeOptions{Complete: stateTag})
		if err != nil { // ErrCapacity: a tag was added since the capacity check.
			a.log.Error(ctx, "no room for the progress tag", obs.Int("tags", int64(len(cur))))
			a.unrecorded(ctx, newly)
			return merged, false
		}
		if !slices.Equal(tags, cur) {
			if err := a.b.cfg.Objects.PutTags(ctx, a.ref, tags); err != nil {
				a.recordError(ctx, opPutTags, err, newly)
				return merged, false
			}
		}
	}
	return prog, true
}

// replaced reports whether a fresh read no longer marks delivered an index the first read did: the object
// at the key isn't the one this attempt started with.
func (a *attempt) replaced(fresh progress.Progress) bool {
	for i, s := range a.states {
		if s == stateDone && !fresh.Delivered.Has(i) {
			return true
		}
	}
	return false
}

// recordError handles a failed tag read or write after delivery: NoSuchKey follows its rule, anything else
// leaves the delivered indices unrecorded and the message to be retried.
func (a *attempt) recordError(ctx context.Context, op string, err error, newly progress.Set) {
	if errors.Is(err, objstore.ErrNoSuchKey) {
		a.noSuchKeyCtx(ctx)
		return
	}
	a.awsError(ctx, op, err)
	a.unrecorded(ctx, newly)
}

// unrecorded releases a message whose delivered indices couldn't be tagged. The tag must come before any
// DLQ send or deletion (invariant 2), so the only safe step is a retry, which may deliver them again.
func (a *attempt) unrecorded(ctx context.Context, newly progress.Set) {
	if newly.Count() > 0 {
		a.b.cfg.Metrics.recordingFailed.Inc()
		a.log.Error(ctx, "delivered recipients not recorded, a retry may deliver them again",
			obs.Int("recipients", int64(newly.Count())))
	}
	a.release(ctx)
}

// complete finishes a message whose every index is delivered or dropped by policy (design §3.7).
func (a *attempt) complete(ctx context.Context, newly progress.Set) {
	retain := a.b.cfg.Completion == config.Retain
	if !retain && a.etag == "" {
		info, err := a.b.cfg.Objects.Head(ctx, a.ref)
		if err != nil {
			a.recordError(ctx, opHeadObject, err, newly)
			return
		}
		a.etag = info.ETag
	}
	prog, ok := a.writeTags(ctx, newly, true)
	if !ok {
		return
	}
	switch {
	case prog.BlocksDeletion():
		a.log.Warn(ctx, "object kept: it is held or has a tag the bridge can't read",
			obs.Bool("held", prog.Held), obs.Bool("unreadable", prog.Unreadable))
	case !retain:
		err := a.b.cfg.Objects.Delete(ctx, a.ref, a.etag)
		if err != nil && !errors.Is(err, objstore.ErrNoSuchKey) {
			// Without an answer, the delete may still have taken effect: then the next attempt finds the object
			// gone, which isn't a loss. After ErrChanged the key may hold an object this message didn't complete, so
			// losing that one is still reported.
			if !errors.Is(err, objstore.ErrChanged) {
				a.rememberCompleted()
			}
			a.awsError(ctx, opDeleteObject, err)
			a.release(ctx)
			return
		}
	}
	a.rememberCompleted()
	if a.deleteMessage(ctx) {
		a.b.cfg.Metrics.finished.Inc(outcomeCompleted)
	}
}

// rememberCompleted records that every index is delivered and tagged, or dropped by policy, so that finding the
// object gone later counts as done (design §3.4).
func (a *attempt) rememberCompleted() {
	a.b.memory.update(a.ref, func(e *entry) { e.h8, e.completed = a.h8, true })
}

// objectError handles a failed S3 call before delivery: NoSuchKey follows its rule, anything else is
// temporary.
func (a *attempt) objectError(ctx context.Context, op string, err error) {
	if errors.Is(err, objstore.ErrNoSuchKey) {
		a.noSuchKey(ctx)
		return
	}
	a.awsError(ctx, op, err)
	a.temporary(ctx)
}

// temporary releases the message for a retry with backoff, every undecided index counting as temporary.
func (a *attempt) temporary(ctx context.Context) {
	ctx, cancel := a.settleCtx(ctx)
	defer cancel()
	a.release(ctx)
}

func (a *attempt) noSuchKey(ctx context.Context) {
	ctx, cancel := a.settleCtx(ctx)
	defer cancel()
	a.noSuchKeyCtx(ctx)
}

// noSuchKeyCtx applies the NoSuchKey rule (design §3.4): done only if the memory says this notification's
// object completed; a different recipient list is config_conflict; anything else is object_missing.
func (a *attempt) noSuchKeyCtx(ctx context.Context) {
	e, ok := a.b.memory.get(a.ref)
	switch {
	case ok && e.completed && e.h8 == a.h8:
		a.log.Info(ctx, "object already completed and deleted")
		if a.deleteMessage(ctx) {
			a.b.cfg.Metrics.finished.Inc(outcomeCompleted)
		}
	case ok && e.completed:
		a.b.cfg.Metrics.conflicts.Inc()
		a.log.Error(ctx, "config_conflict: the object completed for another recipient list and is gone")
		a.deadLetterCtx(ctx, a.entry(reasonConfigConflict, nil))
	default:
		a.b.cfg.Metrics.missing.Inc()
		a.log.Error(ctx, "object_missing: the object is gone without a completion marker; check the mailbox")
		var failed []int
		for i, s := range a.states {
			if s != stateDone && s != stateDelivered {
				failed = append(failed, i)
			}
		}
		a.deadLetterCtx(ctx, a.entry(reasonObjectMissing, failed))
	}
}

// conflict holds the object and sends the message to the DLQ as config_conflict (design §3.4). Nothing is
// delivered. A hold that can't be written doesn't stop the DLQ send.
func (a *attempt) conflict(ctx context.Context, cur []progress.Tag) {
	mt := a.b.cfg.Metrics
	mt.conflicts.Inc()
	a.log.Error(ctx, "config_conflict: the progress tag belongs to another recipient list; object held")
	tags, err := progress.AddHold(cur)
	if err == nil && !slices.Equal(tags, cur) {
		err = a.b.cfg.Objects.PutTags(ctx, a.ref, tags)
		if err != nil {
			a.awsError(ctx, opPutTags, err)
		}
	}
	if err != nil {
		mt.holdFailed.Inc()
		a.log.Error(ctx, "hold_failed: the config_conflict hold couldn't be written")
	}
	a.deadLetterCtx(ctx, a.entry(reasonConfigConflict, nil))
}

func (a *attempt) unreadable(ctx context.Context) {
	a.b.cfg.Metrics.unreadable.Inc()
	a.log.Error(ctx, "object has a bridge tag the bridge can't read; it won't be deleted")
}

// deadLetter sends the message to the DLQ and deletes it, on a settle context.
func (a *attempt) deadLetter(ctx context.Context, e queue.DLQEntry) {
	ctx, cancel := a.settleCtx(ctx)
	defer cancel()
	a.deadLetterCtx(ctx, e)
}

// deadLetterCtx sends the message to the DLQ, then deletes it from the source queue (design §3.9). A
// remainder already sent for this same SQS message isn't sent again. A failed send is temporary.
func (a *attempt) deadLetterCtx(ctx context.Context, e queue.DLQEntry) {
	e.RedriveBy = a.redriveBy()
	known := a.ref != objstore.Ref{}
	if mem, ok := a.b.memory.get(a.ref); !known || !ok || mem.dlqSent != a.m.ID {
		if err := a.m.Settle.SendToDLQ(ctx, e); err != nil {
			a.awsError(ctx, opSendDLQ, err)
			a.release(ctx)
			return
		}
		a.b.cfg.Metrics.dlq.Inc(e.Reason)
		if known {
			a.b.memory.update(a.ref, func(m *entry) { m.dlqSent = a.m.ID })
		}
	}
	a.log.Warn(ctx, "message sent to the DLQ", obs.Token("reason", e.Reason),
		obs.Int("failed_indices", int64(len(e.FailedIndices))))
	if a.deleteMessage(ctx) {
		a.b.cfg.Metrics.finished.Inc(outcomeDeadLettered)
	}
}

// redriveBy is the bridge_redrive_by deadline (design §3.10): mail.timestamp plus RedriveWindow, so the
// object outlives the redrive by H and 2 days. A timestamp later than now is taken as now, since SES can't have
// received the mail after the bridge read its notification; that keeps a skewed or forged value from pushing
// the deadline past the object's expiry. Without a timestamp the attribute is left out.
func (a *attempt) redriveBy() time.Time {
	if a.received.IsZero() {
		return time.Time{}
	}
	t := a.received
	if now := a.b.now(); t.After(now) {
		t = now
	}
	return t.Add(a.b.cfg.RedriveWindow)
}

// release makes the message visible again after a backoff (design §3.1).
func (a *attempt) release(ctx context.Context) {
	a.b.cfg.Metrics.finished.Inc(outcomeRetry)
	if err := a.m.Settle.Release(ctx); err != nil {
		a.awsError(ctx, opRelease, err)
	}
}

// deleteMessage deletes the message from the source queue and reports whether it did. A failure leaves it
// to reappear, and the idempotency rules handle the redelivery (design §3.4).
func (a *attempt) deleteMessage(ctx context.Context) bool {
	if err := a.m.Settle.Delete(ctx); err != nil {
		a.awsError(ctx, opDeleteMessage, err)
		a.b.cfg.Metrics.finished.Inc(outcomeRetry)
		return false
	}
	return true
}

// awsError counts and logs a failed AWS call by class, code and status only (design §5.2).
func (a *attempt) awsError(ctx context.Context, op string, err error) {
	class := awsclient.Classify(err)
	if ctx.Err() != nil && class == awsclient.ClassNetwork {
		class = awsclient.ClassCanceled
	}
	a.b.cfg.Metrics.awsErrors.Inc(op, class.String())
	attrs := withToken([]obs.Attr{
		obs.Token("op", op), obs.Token("class", class.String()), obs.Int("status", int64(awsclient.Status(err))),
	}, "code", awsclient.Code(err))
	msg, loud := awsLog(class)
	if loud {
		a.log.Error(ctx, msg, attrs...)
	} else {
		a.log.Warn(ctx, msg, attrs...)
	}
}

// withToken adds a token to attrs, or nothing when v is empty: a value that is absent (no AWS error code, enhanced
// status code or SES message ID) must not look like one obs refused to log, which it writes as "[invalid]".
func withToken(attrs []obs.Attr, k obs.Key, v string) []obs.Attr {
	if v == "" {
		return attrs
	}
	return append(attrs, obs.Token(k, v))
}

// awsLog picks the log message for a failed AWS call, and whether it's logged loudly: credential,
// permission, clock and TLS policy errors need an operator (design §3.1).
func awsLog(class awsclient.Class) (obs.Msg, bool) {
	switch class {
	case awsclient.ClassClockSkew:
		return "AWS rejected the request time; check the clock (NTP)", true
	case awsclient.ClassAuth, awsclient.ClassTLSPolicy:
		return "AWS call failed", true
	case awsclient.ClassOther, awsclient.ClassCanceled, awsclient.ClassThrottle, awsclient.ClassServer,
		awsclient.ClassClient, awsclient.ClassNetwork:
	}
	return "AWS call failed", false
}

func (a *attempt) anyPerm() bool { return slices.Contains(a.states, statePerm) }

// classify sets the state of every index the tag marks delivered, that a verdict drops or that failed the
// recipient checks, and returns the rest, still pending (design §3.2 steps 1 to 3).
func (a *attempt) classify(prog progress.Progress, drop bool) []mailbox.Recipient {
	var pending []mailbox.Recipient
	for i, r := range a.n.Recipients {
		switch addr, err := r.Address(); {
		case prog.Delivered.Has(i): // Invariant 3, even for a recipient this build can't parse (§3.2 step 1).
			a.states[i] = stateDone
		case drop:
			a.states[i] = stateDropped
		case err != nil:
			a.perm(i, reasonBadRecipient)
		default:
			pending = append(pending, mailbox.Recipient{Index: i, Address: addr})
		}
	}
	return pending
}

// roomForTags checks, before any LMTP connection, that our tag will fit (design §3.2 step 5), and sends the
// message to the DLQ as tag_capacity when it won't. Room is needed only where a tag will be written: a
// delivery, or the retain state tag on completion. Without either, a bad_recipient remainder or a verdict
// drop keeps its own outcome (design §3.2 step 3, §3.8).
func (a *attempt) roomForTags(ctx context.Context, tags []progress.Tag, targets []mailbox.Target) bool {
	retain := a.b.cfg.Completion == config.Retain
	if err := progress.CheckCapacity(tags, retain); err == nil || len(targets) == 0 && (!retain || a.anyPerm()) {
		return true
	}
	a.log.Error(ctx, "no room for the progress tag", obs.Int("tags", int64(len(tags))))
	a.deadLetter(ctx, a.entry(reasonTagCapacity, nil))
	return false
}
