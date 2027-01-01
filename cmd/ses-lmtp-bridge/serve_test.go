// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/bridge"
	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/lmtpfake"
)

const (
	testMap  = "/config/map.yaml"
	testID   = "d6iitobk75ur44p8kdnnp7g2n800"
	testETag = `"0123456789abcdef"`
	// testBody is a message whose bytes must never reach a log line.
	testBody = "From: sender@example.net\r\nSubject: canary-subject\r\n\r\ncanary-body\r\n"
)

// canaries are strings from addresses, headers and the body that no log line may contain (design §5.2).
// The queue, account and bucket names pass obs.Token, so only this check keeps them out.
var canaries = []string{
	"@", "example.com", "example.net", "alice", "canary", "sender", "111122223333", "ses-inbound",
	"example-inbound-mail",
}

// testSource is a configuration source with env and the mailbox map file.
func testSource(env map[string]string) config.Source {
	files := map[string][]byte{testMap: []byte("mailboxes:\n  \"alice@example.com\": \"alice@example.com\"\n")}
	return config.Source{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		ReadFile: func(name string, limit int64) ([]byte, error) {
			b, ok := files[name]
			if !ok {
				return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
			}
			return b[:min(int64(len(b)), limit+1)], nil
		},
	}
}

// validSource is a valid configuration, with extra settings added or replaced.
func validSource(extra map[string]string) config.Source {
	env := map[string]string{
		"SQS_QUEUE_URL":        "https://sqs.eu-west-1.amazonaws.com/111122223333/ses-inbound",
		"DLQ_URL":              "https://sqs.eu-west-1.amazonaws.com/111122223333/ses-inbound-dlq",
		"LMTP_ADDR":            "lmtp.example.net:24",
		"LMTP_TLS_SERVER_NAME": lmtpfake.ServerName,
		"CONFIG_FILE":          testMap,
		"S3_LIFECYCLE_DAYS":    "45",
		"LOG_LEVEL":            "debug",
	}
	maps.Copy(env, extra)
	return testSource(env)
}

// failOpen is an opener that fails the test: flag handling must not reach AWS.
func failOpen(t *testing.T) opener {
	t.Helper()
	return func(context.Context, *config.Config, func(queue.Op, error)) (backend, error) {
		t.Error("opened AWS")
		return backend{}, errors.New("unexpected open")
	}
}

// fakeSource hands its messages to the handler, one goroutine each, then waits for ctx like queue.Run:
// handlers' contexts derive from work.
type fakeSource struct {
	msgs    []bridge.Message
	started chan struct{} // closed once every handler has started
	ran     chan struct{} // closed when Run returns
}

func (f *fakeSource) Run(ctx, work context.Context, h func(context.Context, bridge.Message)) {
	defer close(f.ran)
	var wg sync.WaitGroup
	for _, m := range f.msgs {
		wg.Go(func() { h(work, m) })
	}
	close(f.started)
	<-ctx.Done()
	wg.Wait()
}

func (f *fakeSource) Alive() time.Time { return time.Now() }

// settler records how a message was settled.
type settler struct {
	mu  sync.Mutex
	ops []string
	dlq []queue.DLQEntry
}

func (s *settler) add(op string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ops = append(s.ops, op)
}

func (s *settler) list() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ops)
}

func (s *settler) Delete(context.Context) error  { s.add("delete"); return nil }
func (s *settler) Release(context.Context) error { s.add("release"); return nil }
func (s *settler) SendToDLQ(_ context.Context, e queue.DLQEntry) error {
	s.add("dlq")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dlq = append(s.dlq, e)
	return nil
}

// objects is one S3 object holding testBody.
type objects struct {
	mu      sync.Mutex
	tags    []progress.Tag
	deleted bool
}

func (o *objects) Get(context.Context, objstore.Ref) (*objstore.Object, error) {
	return &objstore.Object{
		Size: int64(len(testBody)), ETag: testETag,
		Checksummed: true,
		Body:        io.NopCloser(strings.NewReader(testBody)),
	}, nil
}

func (o *objects) Head(context.Context, objstore.Ref) (objstore.Info, error) {
	return objstore.Info{Size: int64(len(testBody)), ETag: testETag}, nil
}

func (o *objects) Tags(context.Context, objstore.Ref) ([]progress.Tag, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.tags), nil
}

func (o *objects) PutTags(_ context.Context, _ objstore.Ref, tags []progress.Tag) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.tags = slices.Clone(tags)
	return nil
}

func (o *objects) Delete(context.Context, objstore.Ref, string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.deleted = true
	return nil
}

func (o *objects) wasDeleted() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.deleted
}

// notification is an SES notification for testBody's object, to alice.
func notification(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"notificationType": "Received",
		"receipt": map[string]any{
			"recipients":   []string{"alice@example.com"},
			"spamVerdict":  map[string]string{"status": "PASS"},
			"virusVerdict": map[string]string{"status": "PASS"},
			"action": map[string]any{
				"type": "S3", "topicArn": "arn:aws:sns:eu-west-1:111122223333:ses-inbound",
				"bucketName": "example-inbound-mail", "objectKey": testID,
			},
		},
		"mail": map[string]any{"source": "sender@example.net", "messageId": testID, "timestamp": testReceived.Format(time.RFC3339)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// testReceived is the notification's mail.timestamp, well before any test runs.
var testReceived = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// syncBuffer is a log sink safe for concurrent writes.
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

// harness runs serve with one message, a fake LMTP server and fakes for AWS.
type harness struct {
	t    *testing.T
	lm   *lmtpfake.Server
	src  *fakeSource
	set  *settler
	obj  *objects
	logs *syncBuffer
	out  *syncBuffer // stdout
	cfg  *config.Config

	onError func(queue.Op, error) // the poll loop's error callback serve passed to open
	opened  bool
	// retention is the report open returns: by default, design §3.10's worked example, which passes.
	retention queue.Report
	dialled   chan struct{} // closed when the LMTP client first connects
}

func newHarness(t *testing.T, script lmtpfake.Script, extra map[string]string) *harness {
	t.Helper()
	cfg, err := config.Load(validSource(extra))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		t: t, lm: lmtpfake.New(t, script), set: &settler{}, obj: &objects{}, logs: &syncBuffer{}, out: &syncBuffer{}, cfg: cfg,
		retention: passingReport,
	}
	// config wants a fixed port; tests take any free one.
	cfg.MetricsAddr = "127.0.0.1:0"
	if cfg.PprofAddr != "" {
		cfg.PprofAddr = "127.0.0.1:0"
	}
	cfg.LMTP.RootCAs = h.lm.RootCAs()
	h.dialled = make(chan struct{})
	var once sync.Once
	cfg.LMTP.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		once.Do(func() { close(h.dialled) })
		return h.lm.Dial(ctx, network, addr)
	}
	h.src = &fakeSource{
		msgs:    []bridge.Message{{ID: "sqs-1", Body: notification(t), ReceiveCount: 1, Settle: h.set}},
		started: make(chan struct{}),
		ran:     make(chan struct{}),
	}
	return h
}

func (h *harness) env() env {
	return env{stdout: h.out, stderr: h.logs, open: func(
		_ context.Context, _ *config.Config, onError func(queue.Op, error),
	) (backend, error) {
		h.onError = onError
		h.opened = true
		return backend{src: h.src, objects: h.obj, retention: h.retention}, nil
	}}
}

// start runs serve in the background and returns a channel with its exit code.
func (h *harness) start(ctx context.Context) <-chan int {
	code := make(chan int, 1)
	go func() { code <- serve(ctx, h.cfg, h.env()) }()
	return code
}

func (h *harness) checkLogs() {
	h.t.Helper()
	h.checkCanaries("logs", h.logs.String())
	h.checkCanaries("stdout", h.out.String())
}

// checkOutcome checks whether the one delivery was committed, how the message was settled and whether the
// object was deleted (only after a committed delivery), and the logs.
func (h *harness) checkOutcome(wantCommit bool, wantSettle []string) {
	h.t.Helper()
	h.lm.Wait()
	s := h.lm.Sessions()
	if len(s) != 1 || s[0].Committed != wantCommit {
		h.t.Errorf("sessions = %+v, want one with Committed %v", s, wantCommit)
	}
	if got := h.set.list(); !slices.Equal(got, wantSettle) {
		h.t.Errorf("settled %v, want %v", got, wantSettle)
	}
	if h.obj.wasDeleted() != wantCommit {
		h.t.Errorf("object deleted = %v, want %v", h.obj.wasDeleted(), wantCommit)
	}
	h.checkLogs()
}

// checkCanaries checks that out holds no canary, as written or in the encodings a leak might take.
func (h *harness) checkCanaries(name, out string) {
	h.t.Helper()
	for _, c := range canaries {
		for _, form := range []string{
			c, base64.StdEncoding.EncodeToString([]byte(c)), hex.EncodeToString([]byte(c)),
			url.QueryEscape(c),
		} {
			if (form == c || len(form) > 3) && strings.Contains(out, form) {
				h.t.Errorf("%s contain %q (canary %q):\n%s", name, form, c, out)
			}
		}
	}
}

// scrape returns the body of a GET on the metrics server.
func (h *harness) scrape(path string) string {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodGet,
		"http://127.0.0.1:"+port(h.t, h.logs.String(), "metrics")+path, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

func wait(t *testing.T, code <-chan int) int {
	t.Helper()
	select {
	case c := <-code:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("serve didn't return")
		return -1
	}
}

// TestServeDelivers runs a message through the bridge, then shuts down cleanly.
func TestServeDelivers(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	code := h.start(ctx)
	<-h.src.started
	deadline := time.Now().Add(5 * time.Second)
	for len(h.set.list()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	metrics := h.scrape("/metrics")
	if !strings.Contains(metrics, `seslmtp_messages_finished_total{outcome="completed"} 1`) {
		t.Errorf("metrics lack the completed message:\n%s", metrics)
	}
	h.checkCanaries("metrics", metrics)
	for _, path := range []string{"/healthz", "/readyz"} {
		if got := h.scrape(path); got != "ok\n" && got != "ok" {
			t.Errorf("%s = %q, want ok", path, got)
		}
	}
	cancel()
	if c := wait(t, code); c != exitOK {
		t.Errorf("exit code = %d, want %d", c, exitOK)
	}
	if got := h.set.list(); !slices.Equal(got, []string{"delete"}) {
		t.Errorf("settled %v, want [delete]", got)
	}
	if !h.obj.wasDeleted() {
		t.Error("object not deleted")
	}
	h.lm.Wait()
	if s := h.lm.Sessions(); len(s) != 1 || !s[0].Committed || string(s[0].Message) != testBody {
		t.Errorf("sessions = %+v, want one committed delivery of the body", s)
	}
	logs := h.logs.String()
	last := -1
	for _, want := range []string{`"msg":"started"`, `"msg":"shutting down"`, `"msg":"stopped"`} {
		i := strings.Index(logs, want)
		if i <= last {
			t.Errorf("logs lack %s, or have it out of order:\n%s", want, logs)
		}
		last = i
	}
	h.checkLogs()
}

// TestServeShutdown checks design §3.11: after the signal, a delivery in flight finishes if it can within
// SHUTDOWN_TIMEOUT; past it, the final "." is never sent (invariant 5), the SQS message isn't deleted, and
// the bridge still exits 0.
func TestServeShutdown(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		delay      time.Duration // before the 354 reply to DATA
		timeout    string
		wantCommit bool
		wantSettle []string
	}{
		{
			name: "finishes within the deadline", delay: 300 * time.Millisecond, timeout: "5s", wantCommit: true,
			wantSettle: []string{"delete"},
		},
		{
			name: "aborts at the deadline", delay: 5 * time.Second, timeout: "1s", wantCommit: false,
			wantSettle: []string{"release"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, lmtpfake.Script{Delay: map[lmtpfake.Step]time.Duration{lmtpfake.StepData: tt.delay}},
				map[string]string{"SHUTDOWN_TIMEOUT": tt.timeout})
			ctx, cancel := context.WithCancel(t.Context())
			code := h.start(ctx)
			<-h.src.started
			<-h.dialled // the delivery has connected
			signalled := time.Now()
			cancel()
			if c := wait(t, code); c != exitOK {
				t.Errorf("exit code = %d, want %d", c, exitOK)
			}
			if !tt.wantCommit {
				// The shutdown deadline, not the server's delay, ended the delivery.
				if took := time.Since(signalled); took > 4*time.Second {
					t.Errorf("serve took %v after the signal, want about SHUTDOWN_TIMEOUT", took)
				}
			}
			h.checkOutcome(tt.wantCommit, tt.wantSettle)
		})
	}
}

// TestServeOpenErrors checks that start-up failures exit 1 with a fixed, value-free log line.
func TestServeOpenErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err  error
		want string
	}{
		{&errOpen{stage: "aws_config", err: awsclient.ErrRegion}, "can't load the AWS configuration"},
		{&errOpen{stage: "aws_config", err: awsclient.ErrLoad}, "can't load the AWS configuration"},
		{&errOpen{stage: "aws_config", err: awsclient.ErrCABundle}, "AWS_CA_BUNDLE and ca_bundle are unsupported"},
		{&errOpen{stage: "aws_config", err: awsclient.ErrCredentialSource}, "credential_process"},
		{&errOpen{stage: "source_queue", err: queue.ErrVisibility}, "visibility timeout is missing or below 10s"},
		{
			&errOpen{stage: "queue_attributes", err: queue.ErrAttributes},
			`"msg":"SQS returned queue attributes the bridge can't read"}`,
		},
		{
			&errOpen{stage: "queue_attributes", err: &queue.AttributesError{Queue: queue.DeadLetterQueue, Err: statusErr(503)}},
			`"msg":"can't read a queue's attributes","queue":"dlq","class":"server","status":503}`,
		},
		{
			&errOpen{stage: "source_queue", err: errVisibilityChanged},
			`"msg":"the source queue's visibility timeout changed during start-up; restart"}`,
		},
		{
			&retentionError{report: queue.Report{Failed: []queue.Check{queue.CheckRedriveTarget}}},
			`"msg":"the source queue's redrive policy doesn't target the DLQ_URL queue","check":"redrive_target"}`,
		},
		{
			&errOpen{stage: "source_queue", err: errors.New("https://sqs.example.com/alice@example.com")},
			`"msg":"can't open the source queue","class":"other"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, lmtpfake.Script{}, nil)
			e := h.env()
			e.open = func(context.Context, *config.Config, func(queue.Op, error)) (backend, error) {
				return backend{}, tt.err
			}
			if c := serve(t.Context(), h.cfg, e); c != exitError {
				t.Errorf("exit code = %d, want %d", c, exitError)
			}
			if !strings.Contains(h.logs.String(), tt.want) {
				t.Errorf("logs = %s, want %q", h.logs.String(), tt.want)
			}
			h.checkLogs()
		})
	}
	if got := (&errOpen{stage: "aws_config", err: awsclient.ErrRegion}).Error(); got != "open aws_config failed" {
		t.Errorf("Error() = %q", got)
	}
}

// TestServeListenError checks that a metrics or pprof address that can't be listened on fails start-up.
func TestServeListenError(t *testing.T) {
	t.Parallel()
	busy, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	for _, name := range []string{"metrics", "pprof"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, lmtpfake.Script{}, nil)
			if name == "metrics" {
				h.cfg.MetricsAddr = busy.Addr().String()
			} else {
				h.cfg.PprofAddr = busy.Addr().String()
			}
			if c := serve(t.Context(), h.cfg, h.env()); c != exitError {
				t.Errorf("exit code = %d, want %d", c, exitError)
			}
			want := `"msg":"can't listen on an HTTP address","server":"` + name + `"`
			if !strings.Contains(h.logs.String(), want) {
				t.Errorf("logs = %s, want %s", h.logs.String(), want)
			}
			select {
			case <-h.src.started:
				t.Error("the poll loop ran")
			default:
			}
		})
	}
}

// TestServePprof checks that DEBUG_PPROF starts a profile server, and that the bridge still stops cleanly.
func TestServePprof(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, map[string]string{"DEBUG_PPROF": "127.0.0.1:6060"})
	h.src.msgs = nil
	ctx, cancel := context.WithCancel(t.Context())
	code := h.start(ctx)
	<-h.src.started
	u := "http://127.0.0.1:" + port(t, h.logs.String(), "pprof") + "/debug/pprof/heap"
	if status := get(t, u); status != http.StatusOK {
		t.Errorf("GET heap profile: status %d, want 200", status)
	}
	cancel()
	if c := wait(t, code); c != exitOK {
		t.Errorf("exit code = %d, want %d", c, exitOK)
	}
}

// port returns the port the named server logged that it listens on.
func port(t *testing.T, logs, server string) string {
	t.Helper()
	for line := range strings.SplitSeq(logs, "\n") {
		var l struct {
			Msg, Server string
			Port        int
		}
		if json.Unmarshal([]byte(line), &l) == nil && l.Msg == "listening" && l.Server == server {
			return strconv.Itoa(l.Port)
		}
	}
	t.Fatalf("no listening line for %s in:\n%s", server, logs)
	return ""
}

// get returns the status of a GET, or 0 when there's no response.
func get(t *testing.T, u string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestServeHTTPFailure checks that the metrics server failing while the bridge runs stops the poll loop and
// exits 1.
func TestServeHTTPFailure(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	h.src.msgs = nil
	e := h.env()
	e.serveHTTP = func(_ context.Context, ln net.Listener, _ http.Handler, _ *obs.Logger) error {
		_ = ln.Close()
		<-h.src.started // fail once the poll loop runs
		return obs.ErrServe
	}
	code := make(chan int, 1)
	go func() { code <- serve(t.Context(), h.cfg, e) }() // ctx never ends: only the failure can stop it
	if c := wait(t, code); c != exitError {
		t.Errorf("exit code = %d, want %d", c, exitError)
	}
	select {
	case <-h.src.ran:
	default:
		t.Error("the poll loop didn't stop")
	}
	if want := `"msg":"stopped after an HTTP server failed"`; !strings.Contains(h.logs.String(), want) {
		t.Errorf("logs = %s, want %s", h.logs.String(), want)
	}
}

// TestQueueOptions checks that the queue gets each setting in the right place.
func TestQueueOptions(t *testing.T) {
	t.Parallel()
	cfg, err := config.Load(validSource(map[string]string{
		"CONCURRENCY": "4", "MAX_MESSAGES": "7", "BACKOFF_CAP": "3m", "AWS_BACKOFF_CAP": "40s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	called := false
	o := queueOptions(cfg, func(queue.Op, error) { called = true })
	if o.QueueURL != "https://sqs.eu-west-1.amazonaws.com/111122223333/ses-inbound" ||
		o.DLQURL != "https://sqs.eu-west-1.amazonaws.com/111122223333/ses-inbound-dlq" ||
		o.Concurrency != 4 || o.MaxMessages != 7 || o.BackoffCap != 3*time.Minute ||
		o.AWSBackoffCap != 40*time.Second {
		t.Errorf("queueOptions() = %+v", o)
	}
	o.OnError(queue.OpReceive, nil)
	if !called {
		t.Error("OnError isn't the callback given")
	}
}

// TestServeServerFails checks that an HTTP server failing after start-up stops the bridge with exit 1.
func TestServeServerFails(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	h.src.msgs = nil
	var wg sync.WaitGroup
	failed := make(chan struct{})
	ok := startServer(t.Context(), &wg, "metrics", "127.0.0.1:0", obs.NewLogger(h.logs, config.LevelInfo),
		func() { close(failed) },
		func(context.Context, net.Listener) error { return obs.ErrServe })
	if !ok {
		t.Fatal("startServer failed to listen")
	}
	<-failed
	wg.Wait()
	if want := `"msg":"HTTP server failed","server":"metrics"`; !strings.Contains(h.logs.String(), want) {
		t.Errorf("logs = %s, want %s", h.logs.String(), want)
	}
}

// TestPollErrors checks how the poll loop's own errors are counted and logged (design §3.1, §5.2).
func TestPollErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		op        queue.Op
		err       error
		wantLevel string
		wantMsg   string
		wantClass string
	}{
		{queue.OpReceive, queue.ErrNoHandle, "WARN", "SQS returned a message without a receipt handle", classNoHandle},
		{queue.OpReceive, errors.New("alice@example.com"), "WARN", "SQS call failed", "other"},
		{queue.OpHeartbeat, context.Canceled, "DEBUG", "SQS call cancelled", "canceled"},
		{queue.OpReceive, awsclient.ErrPlaintext, "ERROR", "AWS connection refused by the post-quantum TLS policy", "tls_policy"},
		{queue.OpRelease, statusErr(503), "WARN", "SQS call failed", "server"},
		{
			queue.OpReceive, &awsclient.CredentialError{Err: errors.New("x")}, "ERROR",
			"AWS rejected the credentials or permissions", "auth",
		},
	}
	for _, tt := range tests {
		t.Run(tt.wantMsg, func(t *testing.T) {
			t.Parallel()
			reg := obs.NewRegistry()
			m := newMainMetrics(reg)
			var logs syncBuffer
			m.pollError(t.Context(), obs.NewLogger(&logs, config.LevelDebug), tt.op, tt.err)
			want := `"level":"` + tt.wantLevel + `","msg":"` + tt.wantMsg + `"`
			if !strings.Contains(logs.String(), want) {
				t.Errorf("logs = %s, want %s", logs.String(), want)
			}
			var out bytes.Buffer
			if _, err := reg.WriteTo(&out); err != nil {
				t.Fatal(err)
			}
			series := `seslmtp_sqs_poll_errors_total{op="` + string(tt.op) + `",class="` + tt.wantClass + `"} 1`
			if !strings.Contains(out.String(), series) {
				t.Errorf("metrics lack %s", series)
			}
			for _, c := range canaries {
				if strings.Contains(logs.String(), c) {
					t.Errorf("logs contain %q", c)
				}
			}
		})
	}
}

// TestServePollErrorsWired checks that serve hands the poll loop an error callback that logs.
func TestServePollErrorsWired(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	h.src.msgs = nil
	ctx, cancel := context.WithCancel(t.Context())
	code := h.start(ctx)
	<-h.src.started
	h.onError(queue.OpReceive, queue.ErrNoHandle)
	cancel()
	wait(t, code)
	if !strings.Contains(h.logs.String(), "without a receipt handle") {
		t.Errorf("logs = %s", h.logs.String())
	}
}

func TestAliveGauge(t *testing.T) {
	t.Parallel()
	reg := obs.NewRegistry()
	m := newMainMetrics(reg)
	m.setAlive(time.Unix(0, 0)) // never alive: left at zero
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.watchAlive(ctx, func() time.Time { return time.Unix(1_800_000_000, 500_000_000) })
	var out bytes.Buffer
	if _, err := reg.WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	if want := "seslmtp_last_alive_timestamp_seconds 1.8000000005e+09\n"; !strings.Contains(out.String(), want) {
		t.Errorf("metrics = %s, want %s", out.String(), want)
	}
}

// statusErr is an error carrying an HTTP status, as an SDK response error does.
type statusErr int

func (e statusErr) Error() string       { return "https://sqs.example.com/ alice@example.com" }
func (e statusErr) HTTPStatusCode() int { return int(e) }

func TestAWSAttrsStatus(t *testing.T) {
	t.Parallel()
	var logs syncBuffer
	obs.NewLogger(&logs, config.LevelInfo).Info(t.Context(), "x", awsAttrs(statusErr(503))...)
	if want := `"class":"server","status":503}`; !strings.Contains(logs.String(), want) {
		t.Errorf("logs = %s, want %s", logs.String(), want)
	}
}

// TestRunServes checks that run, with a valid configuration and no flags, starts serving: here it reaches
// AWS, which fails.
func TestRunServes(t *testing.T) {
	t.Parallel()
	var stderr syncBuffer
	opened := false
	e := env{stdout: io.Discard, stderr: &stderr, source: validSource(nil), open: func(
		context.Context, *config.Config, func(queue.Op, error),
	) (backend, error) {
		opened = true
		return backend{}, &errOpen{stage: "aws_config", err: awsclient.ErrLoad}
	}}
	if c := run(t.Context(), nil, e); c != exitError || !opened {
		t.Errorf("exit code = %d, opened = %v; want %d, true", c, opened, exitError)
	}
}

// TestOpenAWSRegion checks that openAWS stops at the AWS configuration, before any request, without a region.
func TestOpenAWSRegion(t *testing.T) {
	t.Parallel()
	_, err := openAWS(t.Context(), &config.Config{}, nil)
	var oe *errOpen
	if !errors.As(err, &oe) || oe.stage != "aws_config" || !errors.Is(err, awsclient.ErrRegion) {
		t.Errorf("openAWS() = %v, want an aws_config ErrRegion", err)
	}
}

// TestServeBridgeError checks that a configuration the LMTP client refuses stops start-up before AWS.
func TestServeBridgeError(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	h.cfg.LMTP.Addr = "no-port"
	if c := serve(t.Context(), h.cfg, h.env()); c != exitError {
		t.Errorf("exit code = %d, want %d", c, exitError)
	}
	if want := `"msg":"can't start the LMTP client"`; !strings.Contains(h.logs.String(), want) {
		t.Errorf("logs = %s, want %s", h.logs.String(), want)
	}
	if h.opened {
		t.Error("AWS was opened before the LMTP client was checked")
	}
}

// TestServeNoRedriveWindow checks that a report without a redrive window stops start-up: the bridge can't set
// bridge_redrive_by without one (design §3.10).
func TestServeNoRedriveWindow(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	h.retention.RedriveWindow = 0
	if c := serve(t.Context(), h.cfg, h.env()); c != exitError {
		t.Errorf("exit code = %d, want %d", c, exitError)
	}
	if want := `"msg":"can't start the bridge"`; !strings.Contains(h.logs.String(), want) {
		t.Errorf("logs = %s, want %s", h.logs.String(), want)
	}
}

// TestServeSignalDuringOpen checks that a signal while connecting to AWS exits 0, not as a failure.
func TestServeSignalDuringOpen(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	e := h.env()
	e.open = func(ctx context.Context, _ *config.Config, _ func(queue.Op, error)) (backend, error) {
		cancel()
		return backend{}, &errOpen{stage: "source_queue", err: ctx.Err()}
	}
	if c := serve(ctx, h.cfg, e); c != exitOK {
		t.Errorf("exit code = %d, want %d", c, exitOK)
	}
	if want := `"msg":"stopped before start-up finished"`; !strings.Contains(h.logs.String(), want) {
		t.Errorf("logs = %s, want %s", h.logs.String(), want)
	}
}

// TestServeRejectedReply checks that an LMTP reply quoting the recipient never reaches the logs or stdout,
// and that the permanent rejection goes to the DLQ.
func TestServeRejectedReply(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{Rcpt: []string{"550 5.1.1 <alice@example.com> canary unknown user"}}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	code := h.start(ctx)
	<-h.src.started
	deadline := time.Now().Add(5 * time.Second)
	for len(h.set.list()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if c := wait(t, code); c != exitOK {
		t.Errorf("exit code = %d, want %d", c, exitOK)
	}
	if got := h.set.list(); !slices.Equal(got, []string{"dlq", "delete"}) {
		t.Errorf("settled %v, want [dlq delete]", got)
	}
	// The redrive window comes from the retention report (design §3.10).
	h.set.mu.Lock()
	defer h.set.mu.Unlock()
	if want := testReceived.Add(passingReport.RedriveWindow); len(h.set.dlq) != 1 || !h.set.dlq[0].RedriveBy.Equal(want) {
		t.Errorf("DLQ %+v, want RedriveBy %v", h.set.dlq, want)
	}
	h.checkLogs()
}

// stalledObject is an object whose body stalls halfway on the first GetObject, as objstore reports it.
type stalledObject struct {
	*objects
	gets int
}

func (o *stalledObject) Get(ctx context.Context, r objstore.Ref) (*objstore.Object, error) {
	obj, err := o.objects.Get(ctx, r)
	if o.gets++; o.gets == 1 {
		obj.Body = io.NopCloser(io.MultiReader(
			strings.NewReader(testBody[:len(testBody)/2]), iotest.ErrReader(objstore.ErrStalled)))
	}
	return obj, err
}

// TestStalledBodyRetried covers §9 case 37 from the object to the SQS message, with the real LMTP client: a body
// that stalls mid-DATA (design §3.5) is never committed, and the message is released, not deleted or sent to the
// DLQ. The next attempt reads the object again and delivers all of it.
func TestStalledBodyRetried(t *testing.T) {
	t.Parallel()
	h := newHarness(t, lmtpfake.Script{}, nil)
	client, err := lmtp.New(h.cfg.LMTP)
	if err != nil {
		t.Fatal(err)
	}
	obj := &stalledObject{objects: h.obj}
	b, err := newBridge(h.cfg, client, backend{objects: obj, retention: h.retention}, obs.NewRegistry(),
		obs.NewLogger(h.logs, h.cfg.LogLevel))
	if err != nil {
		t.Fatal(err)
	}
	b.Handle(t.Context(), h.src.msgs[0])
	h.checkOutcome(false, []string{"release"})
	if tags, err := obj.Tags(t.Context(), objstore.Ref{}); err != nil || len(tags) != 0 {
		t.Errorf("%d tags after a stall, error %v; want none", len(tags), err)
	}
	if !strings.Contains(h.logs.String(), `"stage":"body","reason":"body_read"`) {
		t.Errorf("logs lack the body read failure:\n%s", h.logs.String())
	}

	b.Handle(t.Context(), h.src.msgs[0])
	h.lm.Wait()
	s := h.lm.Sessions()
	if len(s) != 2 || !s[1].Committed || string(s[1].Message) != testBody || obj.gets != 2 {
		t.Errorf("%d GetObject calls, sessions = %+v; want a second, committed delivery of the whole body", obj.gets, s)
	}
	if got := h.set.list(); !slices.Equal(got, []string{"release", "delete"}) || !h.obj.wasDeleted() {
		t.Errorf("settled %v, object deleted = %v", got, h.obj.wasDeleted())
	}
	h.checkLogs()
}
