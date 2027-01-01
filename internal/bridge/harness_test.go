// SPDX-License-Identifier: MIT

package bridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/mailbox"
	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
	"github.com/bshaw/ses-lmtp-bridge/internal/sesnotify"
)

const (
	testBucket = "example-inbound-mail"
	testID     = "d6iitobk75ur44p8kdnnp7g2n800"
	testSQSID  = "5fea7756-0ea4-451a-a703-a558b933e274"
	testETag   = `"0123456789abcdef"`
	// testWindow is the redrive window of design §3.10's worked example: 45 days less H ≈ 3.5 days and 2 days.
	testWindow = 43*24*time.Hour - 300000*time.Second
	// testBody is a message whose bytes must never reach a log or metric.
	testBody = "From: sender@example.net\r\nSubject: canary-subject\r\n\r\ncanary-body\r\n"
)

// testReceived is the notifications' mail.timestamp, a minute before the env's clock.
var testReceived = time.Date(2026, 12, 14, 11, 59, 0, 0, time.UTC)

// canaries are strings from addresses, headers and the body that no log line or metric may contain.
var canaries = []string{"@", "example.com", "example.net", "alice", "bob", "carol", "canary", "sender"}

// rec records the order of the calls the bridge makes, across all fakes.
type rec struct {
	mu  sync.Mutex
	ops []string
}

func (r *rec) add(op string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ops = append(r.ops, op)
}

func (r *rec) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.ops)
}

// errQueue holds scripted errors per operation, consumed in order; a nil entry is a success.
type errQueue struct {
	mu   sync.Mutex
	errs map[string][]error
}

func (q *errQueue) fail(op string, errs ...error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.errs == nil {
		q.errs = map[string][]error{}
	}
	q.errs[op] = append(q.errs[op], errs...)
}

func (q *errQueue) next(op string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.errs[op]) == 0 {
		return nil
	}
	err := q.errs[op][0]
	q.errs[op] = q.errs[op][1:]
	return err
}

// fakeObjects is one S3 object.
type fakeObjects struct {
	errQueue
	rec *rec

	mu             sync.Mutex
	missing        bool
	tags           []progress.Tag
	body           string
	size           int64 // 0: len(body)
	etag           string
	encrypted      bool
	checksummed    bool
	putTags        [][]progress.Tag
	deletedWith    string
	opened, closed int    // bodies Get returned, and those closed since
	onTags         func() // runs on every Tags call, before it answers
	// afterTags runs once, under the lock, after the first Tags call has answered: an object replaced at
	// the same key.
	afterTags func(f *fakeObjects)
}

func (f *fakeObjects) Get(ctx context.Context, r objstore.Ref) (*objstore.Object, error) {
	f.rec.add(op(ctx, "get"))
	if err := f.check(ctx, r, "get"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.encrypted {
		return nil, objstore.ErrEncrypted
	}
	size := f.size
	if size == 0 {
		size = int64(len(f.body))
	}
	f.opened++
	return &objstore.Object{
		Size: size, ETag: f.etag,
		Checksummed: f.checksummed,
		Body:        fakeBody{strings.NewReader(f.body), f},
	}, nil
}

// fakeBody counts its Close. An open body holds an S3 connection.
type fakeBody struct {
	io.Reader
	f *fakeObjects
}

func (b fakeBody) Close() error {
	b.f.mu.Lock()
	defer b.f.mu.Unlock()
	b.f.closed++
	return nil
}

func (f *fakeObjects) Head(ctx context.Context, r objstore.Ref) (objstore.Info, error) {
	f.rec.add(op(ctx, "head"))
	if err := f.check(ctx, r, "head"); err != nil {
		return objstore.Info{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return objstore.Info{Size: int64(len(f.body)), ETag: f.etag}, nil
}

func (f *fakeObjects) Tags(ctx context.Context, r objstore.Ref) ([]progress.Tag, error) {
	f.rec.add(op(ctx, "tags"))
	if f.onTags != nil {
		f.onTags()
	}
	if err := f.check(ctx, r, "tags"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	tags := slices.Clone(f.tags)
	if f.afterTags != nil {
		f.afterTags(f)
		f.afterTags = nil
	}
	return tags, nil
}

func (f *fakeObjects) PutTags(ctx context.Context, r objstore.Ref, tags []progress.Tag) error {
	f.rec.add(op(ctx, "put_tags"))
	if err := f.check(ctx, r, "put_tags"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tags = slices.Clone(tags)
	f.putTags = append(f.putTags, slices.Clone(tags))
	return nil
}

func (f *fakeObjects) Delete(ctx context.Context, r objstore.Ref, etag string) error {
	f.rec.add(op(ctx, "delete_object"))
	if err := f.check(ctx, r, "delete_object"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if etag != f.etag {
		return objstore.ErrChanged
	}
	f.missing, f.deletedWith = true, etag
	return nil
}

var errWrongRef = errors.New("wrong object")

func (f *fakeObjects) check(ctx context.Context, r objstore.Ref, op string) error {
	if r != (objstore.Ref{Bucket: testBucket, Key: testID}) {
		return errWrongRef
	}
	if err := f.next(op); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.missing {
		return objstore.ErrNoSuchKey
	}
	return nil
}

func (f *fakeObjects) currentTags() []progress.Tag {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tags)
}

// fakeLMTP answers with scripted results, by RCPT order. It reads the whole body, like the real client.
type fakeLMTP struct {
	rec *rec

	mu       sync.Mutex
	results  []lmtp.Result // by RCPT order; missing ones are delivered
	measured int64
	group    bool
	got      []lmtp.Message
	bodies   []string
	block    chan struct{} // if set, Deliver waits for it (or ctx) before answering
	started  chan struct{} // if set, Deliver signals it on entry
}

func (l *fakeLMTP) Deliver(ctx context.Context, m lmtp.Message) lmtp.Delivery {
	l.rec.add("deliver")
	if l.started != nil {
		l.started <- struct{}{}
	}
	b, _ := io.ReadAll(m.Body)
	if l.block != nil {
		select {
		case <-l.block:
		case <-ctx.Done():
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got, l.bodies = append(l.got, m), append(l.bodies, string(b))
	d := lmtp.Delivery{Recipients: make([]lmtp.Result, len(m.Recipients)), MeasuredSize: l.measured}
	if ctx.Err() != nil {
		for i := range d.Recipients {
			d.Recipients[i] = lmtp.Result{Reason: lmtp.ReasonAborted, Stage: lmtp.StageBody}
		}
		return d
	}
	d.Committed = true
	if l.group {
		d.Group = lmtp.AllowedGroups[0]
	}
	for i := range d.Recipients {
		d.Recipients[i] = lmtp.Result{Outcome: lmtp.Delivered, Stage: lmtp.StageDot, Code: 250}
		if i < len(l.results) {
			d.Recipients[i] = l.results[i]
		}
	}
	return d
}

func (l *fakeLMTP) messages() []lmtp.Message {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.got)
}

// fakeSettler is one SQS message's settlement.
type fakeSettler struct {
	errQueue
	rec *rec

	mu      sync.Mutex
	entries []queue.DLQEntry
}

func (s *fakeSettler) Delete(ctx context.Context) error {
	s.rec.add(op(ctx, "delete_message"))
	return s.call(ctx, "delete_message")
}

func (s *fakeSettler) Release(ctx context.Context) error {
	s.rec.add(op(ctx, "release"))
	return s.call(ctx, "release")
}

func (s *fakeSettler) SendToDLQ(ctx context.Context, e queue.DLQEntry) error {
	s.rec.add(op(ctx, "dlq"))
	if err := s.call(ctx, "dlq"); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, e)
	return nil
}

func (s *fakeSettler) call(ctx context.Context, op string) error {
	if err := s.next(op); err != nil {
		return err
	}
	return ctx.Err()
}

// op names a call in the log, marked "!" when its context had already ended: S3 and SQS would fail it, so
// recording and settling on the wrong context shows up in every expected call sequence.
func op(ctx context.Context, name string) string {
	if ctx.Err() != nil {
		return name + "!"
	}
	return name
}

func (s *fakeSettler) dlq() []queue.DLQEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.entries)
}

// noTimestamp, as note.received, leaves mail.timestamp out.
const noTimestamp = "none"

// note describes a notification.
type note struct {
	rcpts        []string
	virus, spam  string
	sender       string
	raw          string // replaces the whole body
	received     any    // mail.timestamp: nil means testReceived, noTimestamp leaves it out
	noRecipients bool
}

func (n note) body(t *testing.T) string {
	t.Helper()
	if n.raw != "" {
		return n.raw
	}
	rcpts := n.rcpts
	if rcpts == nil && !n.noRecipients {
		rcpts = []string{"alice@example.com"}
	}
	if rcpts == nil {
		rcpts = []string{}
	}
	sender := n.sender
	if sender == "" {
		sender = "sender@example.net"
	}
	verdict := func(s string) map[string]string {
		if s == "" {
			s = "PASS"
		}
		return map[string]string{"status": s}
	}
	mail := map[string]any{"source": sender, "messageId": testID, "timestamp": n.received}
	switch n.received {
	case nil:
		mail["timestamp"] = testReceived.Format(time.RFC3339)
	case noTimestamp:
		delete(mail, "timestamp")
	}
	b, err := json.Marshal(map[string]any{
		"notificationType": "Received",
		"receipt": map[string]any{
			"recipients":   rcpts,
			"spamVerdict":  verdict(n.spam),
			"virusVerdict": verdict(n.virus),
			"action": map[string]any{
				"type": "S3", "topicArn": "arn:aws:sns:eu-west-1:111122223333:ses-inbound",
				"bucketName": testBucket, "objectKey": testID,
			},
		},
		"mail": mail,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// env is a bridge with fakes around it.
type env struct {
	t    *testing.T
	rec  *rec
	reg  *obs.Registry
	logs *syncBuffer
	obj  *fakeObjects
	lm   *fakeLMTP
	cfg  Config
	mbox mailbox.Config
	b    *Bridge
	now  time.Time

	mu       sync.Mutex
	secrets  []string // per-test canaries: h8 digests of the bodies handled
	settlers []*fakeSettler
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// newEnv builds a bridge with the default policies, and checks its output when the test ends. edit can change the
// configuration before New.
func newEnv(t *testing.T, edit ...func(e *env)) *env {
	t.Helper()
	e := buildEnv(t, edit...)
	t.Cleanup(e.checkPrivacy)
	t.Cleanup(func() {
		if e.obj.opened != e.obj.closed {
			t.Errorf("%d object bodies opened, %d closed", e.obj.opened, e.obj.closed)
		}
	})
	return e
}

// buildEnv is newEnv for a caller that calls checkPrivacy itself. The testing package keeps what a cleanup refers to
// until the parent test ends, which is too much memory for a test that builds thousands.
func buildEnv(t *testing.T, edit ...func(e *env)) *env {
	t.Helper()
	r := &rec{}
	e := &env{
		t: t, rec: r, reg: obs.NewRegistry(), logs: &syncBuffer{},
		obj: &fakeObjects{rec: r, body: testBody, etag: testETag, checksummed: true},
		lm:  &fakeLMTP{rec: r},
		mbox: mailbox.Config{
			Mailboxes: []mailbox.Entry{
				{Source: "alice@example.com", Target: "alice@example.com"},
				{Source: "postmaster@example.com", Target: "alice@example.com"},
				{Source: "bob@example.com", Target: "bob@example.com"},
				{Source: "carol@example.com", Target: "carol@example.com"},
			},
			Key:            address.KeyOptions{Delimiters: "+"},
			PreserveDetail: true,
			Dedupe:         true,
			Unknown:        mailbox.DeliverKnown,
		},
		now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
	}
	e.cfg = Config{
		Objects: e.obj, LMTP: e.lm,
		Completion: config.Delete, Virus: config.DeadLetter, Spam: config.Deliver,
		MaxMessageBytes: 48 << 20, LRUSize: 100, RecordTimeout: 10 * time.Second, RedriveWindow: testWindow,
		Metrics: NewMetrics(e.reg), Log: obs.NewLogger(e.logs, config.LevelDebug),
		Now: func() time.Time { return e.now },
	}
	for _, f := range edit {
		f(e)
	}
	m, err := mailbox.New(e.mbox)
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.Map = m
	e.b, err = New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// checkPrivacy is a small canary test on every test: no address, header or body text in logs or metrics
// (invariant 1).
func (e *env) checkPrivacy() {
	var m bytes.Buffer
	if _, err := e.reg.WriteTo(&m); err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	secrets := append(slices.Clone(canaries), e.secrets...)
	settlers := slices.Clone(e.settlers)
	e.mu.Unlock()
	secrets = append(secrets, testBucket)
	for _, tag := range e.obj.currentTags() {
		if tag.Key == progress.KeyProgress { // h8 and the bitmap; the fixtures' other values are short words
			secrets = append(secrets, tag.Value)
		}
	}
	// An absent value is left out: this marker is for values obs refused to log.
	if out := e.logs.String(); strings.Contains(out, obs.Invalid) {
		e.t.Errorf("a log line has a refused value:\n%s", out)
	}
	outs := []string{e.logs.String(), m.String()}
	for _, s := range settlers {
		for _, d := range s.dlq() {
			outs = append(outs, d.Reason+" "+d.SESMessageID)
		}
	}
	for _, out := range outs {
		for _, c := range secrets {
			if strings.Contains(out, c) {
				e.t.Errorf("output contains %q:\n%s", c, out)
			}
		}
	}
}

// handle runs one message through the bridge and returns its settler.
func (e *env) handle(body string) *fakeSettler {
	e.t.Helper()
	return e.handleCtx(e.t.Context(), body, testSQSID)
}

func (e *env) handleCtx(ctx context.Context, body, id string) *fakeSettler {
	s := &fakeSettler{rec: e.rec}
	e.mu.Lock()
	e.settlers = append(e.settlers, s)
	if m, err := sesnotify.Parse(body, sesnotify.Filter{}); err == nil && m.Kind == sesnotify.KindNotification {
		e.secrets = append(e.secrets, m.Notification.Digest())
	}
	e.mu.Unlock()
	e.b.Handle(ctx, Message{ID: id, Body: body, ReceiveCount: 1, Settle: s})
	return s
}

// metric returns the value of the series line starting with series, or "" if there is none.
func (e *env) metric(series string) string {
	e.t.Helper()
	var b bytes.Buffer
	if _, err := e.reg.WriteTo(&b); err != nil {
		e.t.Fatal(err)
	}
	sc := bufio.NewScanner(&b)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), series+" "); ok {
			return v
		}
	}
	return ""
}

func (e *env) wantMetric(series, want string) {
	e.t.Helper()
	if got := e.metric(series); got != want {
		e.t.Errorf("%s = %q, want %q", series, got, want)
	}
}

func (e *env) wantOps(want ...string) {
	e.t.Helper()
	if got := e.rec.list(); !slices.Equal(got, want) {
		e.t.Errorf("calls:\n got %v\nwant %v", got, want)
	}
}

// digest returns h8 for a notification body.
func digest(t *testing.T, body string) string {
	t.Helper()
	m, err := sesnotify.Parse(body, sesnotify.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return m.Notification.Digest()
}

// deliveredTags returns the tag set marking indices delivered for body, after the tags in base.
func deliveredTags(t *testing.T, body string, n int, base []progress.Tag, indices ...int) []progress.Tag {
	t.Helper()
	s, err := progress.NewSet(n)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range indices {
		s.Add(i)
	}
	tags, _, err := progress.Merge(base, digest(t, body), s, progress.MergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return tags
}

// readTags interprets the fake object's tags for body.
func (e *env) readTags(body string, n int) progress.Progress {
	e.t.Helper()
	return progress.Read(e.obj.currentTags(), digest(e.t, body), n)
}

func delivered(p progress.Progress) []int {
	var out []int
	for i := range p.Delivered.Len() {
		if p.Delivered.Has(i) {
			out = append(out, i)
		}
	}
	return out
}

func perm(r lmtp.Reason, code int) lmtp.Result {
	return lmtp.Result{Outcome: lmtp.Permanent, Reason: r, Stage: lmtp.StageDot, Code: code}
}

func temp(r lmtp.Reason, code int) lmtp.Result {
	return lmtp.Result{Outcome: lmtp.Temporary, Reason: r, Stage: lmtp.StageDot, Code: code}
}
