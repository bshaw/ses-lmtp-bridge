// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/bridge"
	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

// aliveEvery is how often the last-alive gauge is refreshed from the queue.
const aliveEvery = 5 * time.Second

// source is the poll loop: *queue.Queue, adapted so tests can replace it.
type source interface {
	// Run polls until ctx ends and waits for the handlers; handlers' contexts derive from work (queue.Run).
	Run(ctx, work context.Context, h func(context.Context, bridge.Message))
	// Alive is queue.Queue.Alive.
	Alive() time.Time
}

// backend is what serve gets from AWS.
type backend struct {
	src     source
	objects bridge.Objects
	// retention is the outcome of the retention checks (design §3.10), which passed.
	retention queue.Report
}

// opener connects to AWS. onError receives the poll loop's own errors (queue.Options.OnError).
type opener func(ctx context.Context, cfg *config.Config, onError func(queue.Op, error)) (backend, error)

// sqsSource adapts *queue.Queue.
type sqsSource struct{ q *queue.Queue }

func (s sqsSource) Run(ctx, work context.Context, h func(context.Context, bridge.Message)) {
	s.q.Run(ctx, work, func(ctx context.Context, m *queue.Message) { h(ctx, bridge.FromQueue(m)) })
}

func (s sqsSource) Alive() time.Time { return s.q.Alive() }

// errOpen marks an error from openAWS that has already been reduced to something loggable.
type errOpen struct {
	stage string // a token: aws_config, queue_attributes or source_queue
	err   error
}

// Error leaves out the cause, whose SDK text can hold URLs, ARNs and server messages (design §5.2); Unwrap
// keeps it for errors.Is.
func (e *errOpen) Error() string { return "open " + e.stage + " failed" }
func (e *errOpen) Unwrap() error { return e.err }

// openAWS builds the PQ-only AWS clients, runs the retention checks on both queues' attributes (design
// §3.10; a failed check is a *retentionError), opens the queue (reading its visibility timeout) and the object
// store. Nothing is received.
func openAWS(ctx context.Context, cfg *config.Config, onError func(queue.Op, error)) (backend, error) {
	clients, err := awsclient.New(ctx, awsclient.Options{Region: cfg.Region})
	if err != nil {
		return backend{}, &errOpen{stage: "aws_config", err: err}
	}
	r, err := queue.ReadRetention(ctx, clients.SQS, cfg.QueueURL, cfg.DLQURL)
	if err != nil {
		return backend{}, &errOpen{stage: "queue_attributes", err: err}
	}
	rep, err := evaluateRetention(cfg, r)
	if err != nil {
		return backend{}, err
	}
	q, err := queue.Open(ctx, clients.SQS, queueOptions(cfg, onError))
	if err != nil {
		return backend{}, &errOpen{stage: "source_queue", err: err}
	}
	if q.Visibility() != r.Visibility {
		return backend{}, &errOpen{stage: "source_queue", err: errVisibilityChanged}
	}
	return backend{src: sqsSource{q: q}, objects: objstore.New(clients.S3), retention: rep}, nil
}

// queueOptions are the queue's settings from cfg.
func queueOptions(cfg *config.Config, onError func(queue.Op, error)) queue.Options {
	return queue.Options{
		QueueURL: cfg.QueueURL, DLQURL: cfg.DLQURL,
		Concurrency: cfg.Concurrency, MaxMessages: cfg.MaxMessages,
		BackoffCap: cfg.BackoffCap, AWSBackoffCap: cfg.AWSBackoffCap,
		OnError: onError,
	}
}

// serve runs the bridge until ctx ends, then shuts down (design §3.11) and returns the exit code.
func serve(ctx context.Context, cfg *config.Config, e env) int {
	log := obs.NewLogger(e.stderr, cfg.LogLevel)
	reg := obs.NewRegistry()
	reg.Info("seslmtp_build_info", "Build information.",
		map[string]string{"version": metricVersion(buildVersion()), "goversion": goVersion()})
	m := newMainMetrics(reg)

	// The LMTP client first: config has already accepted its settings, so this can't fail on a valid
	// configuration, and if it did, nothing should be asked of AWS first.
	client, err := lmtp.New(cfg.LMTP)
	if err != nil {
		log.Error(ctx, "can't start the LMTP client")
		return exitError
	}
	be, err := e.open(ctx, cfg, func(op queue.Op, err error) { m.pollError(ctx, log, op, err) })
	if err != nil {
		if ctx.Err() != nil {
			// A signal during start-up: nothing was received, so there's nothing to finish.
			log.Info(ctx, "stopped before start-up finished")
			return exitOK
		}
		logOpenError(ctx, log, err)
		return exitError
	}
	reportRetention(ctx, log, be.retention, m.retentionWarning)
	b, err := newBridge(cfg, client, be, reg, log)
	if err != nil {
		log.Error(ctx, "can't start the bridge")
		return exitError
	}

	// srvCtx ends the HTTP servers once the poll loop has returned; a failed server ends the poll loop
	// through runCtx, and the process exits non-zero.
	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	srvCtx, stopSrv := context.WithCancel(context.WithoutCancel(ctx))
	defer stopSrv()
	var wg sync.WaitGroup
	defer func() { stopSrv(); wg.Wait() }() // early returns
	var failed bool
	var failedMu sync.Mutex
	fail := func() {
		failedMu.Lock()
		failed = true
		failedMu.Unlock()
		stopRun()
	}
	h := obs.Handler(reg, obs.Health{Alive: be.src.Alive, Window: cfg.LivenessWindow})
	serveHTTP := e.serveHTTP
	if serveHTTP == nil {
		serveHTTP = obs.Serve
	}
	if !startServer(srvCtx, &wg, "metrics", cfg.MetricsAddr, log, fail, func(ctx context.Context, ln net.Listener) error {
		return serveHTTP(ctx, ln, h, log)
	}) {
		return exitError
	}
	if cfg.PprofAddr != "" && !startServer(srvCtx, &wg, "pprof", cfg.PprofAddr, log, fail,
		func(ctx context.Context, ln net.Listener) error { return obs.ServePprof(ctx, ln, log) }) {
		return exitError
	}
	wg.Go(func() { m.watchAlive(srvCtx, be.src.Alive) })

	work, stopWork := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWork()
	deadline := make(chan *time.Timer, 1)
	go func() {
		<-runCtx.Done()
		// Invariant 5: once the deadline passes, every handler's context ends, and the LMTP client never
		// sends the final "." on an ended context. The handler contexts exist before the signal, so the
		// deadline can only reach them as this cancellation (queue.Run). The timer starts before anything
		// else, so a slow log write can't push the deadline back.
		t := time.AfterFunc(cfg.ShutdownTimeout, stopWork)
		log.Info(ctx, "shutting down", obs.Duration("timeout", cfg.ShutdownTimeout))
		deadline <- t
	}()

	log.Info(ctx, "started", obs.Token("version", metricVersion(buildVersion())),
		obs.Int("concurrency", int64(cfg.Concurrency)))
	be.src.Run(runCtx, work, b.Handle)
	stopRun() // Run returns only once runCtx has ended; this makes sure of it
	(<-deadline).Stop()
	stopWork()
	stopSrv()
	wg.Wait()

	failedMu.Lock()
	defer failedMu.Unlock()
	if failed {
		log.Error(ctx, "stopped after an HTTP server failed")
		return exitError
	}
	log.Info(ctx, "stopped")
	return exitOK
}

// newBridge builds the bridge.
func newBridge(
	cfg *config.Config, client bridge.Deliverer, be backend, reg *obs.Registry, log *obs.Logger,
) (*bridge.Bridge, error) {
	return bridge.New(bridge.Config{
		Objects: be.objects, LMTP: client, Map: cfg.Map,
		Filter: cfg.Filter, Completion: cfg.Completion, Virus: cfg.Virus, Spam: cfg.Spam,
		TraceHeader: cfg.TraceHeader, MaxMessageBytes: cfg.MaxMessageBytes, LRUSize: cfg.LRUSize,
		// The LMTP client's own reply timeout is the first part of POST_DOT_TIMEOUT; the rest records the
		// results (design §3.6 step 2). config keeps the client's part at most half.
		RecordTimeout: cfg.PostDotTimeout - cfg.LMTP.PostDotTimeout,
		RedriveWindow: be.retention.RedriveWindow,
		Metrics:       bridge.NewMetrics(reg),
		Log:           log,
	})
}

// logOpenError logs a failure to reach AWS at start-up with what may be logged of it (design §5.2):
// fixed reasons for configuration errors and failed retention checks, and class, code and status for SDK
// errors.
func logOpenError(ctx context.Context, log *obs.Logger, err error) {
	var re *retentionError
	var ae *queue.AttributesError
	switch {
	case errors.As(err, &re):
		logRetentionFailures(ctx, log, re.report)
	case errors.Is(err, queue.ErrAttributes):
		log.Error(ctx, "SQS returned queue attributes the bridge can't read")
	case errors.As(err, &ae):
		log.Error(ctx, "can't read a queue's attributes", append([]obs.Attr{obs.Token("queue", ae.Queue)},
			awsAttrs(err)...)...)
	case errors.Is(err, errVisibilityChanged):
		log.Error(ctx, "the source queue's visibility timeout changed during start-up; restart")
	case errors.Is(err, awsclient.ErrRegion), errors.Is(err, awsclient.ErrLoad):
		log.Error(ctx, "can't load the AWS configuration")
	case errors.Is(err, awsclient.ErrCABundle):
		log.Error(ctx, "AWS_CA_BUNDLE and ca_bundle are unsupported; use SSL_CERT_FILE")
	case errors.Is(err, awsclient.ErrCredentialSource):
		log.Error(ctx, "SSO, login and credential_process AWS credentials are unsupported")
	case errors.Is(err, queue.ErrVisibility):
		log.Error(ctx, "the source queue's visibility timeout is missing or below 10s")
	default:
		log.Error(ctx, "can't open the source queue", awsAttrs(err)...)
	}
}

// awsAttrs are the parts of an AWS error that may be logged: its class, and its code and HTTP status when
// it has them.
func awsAttrs(err error) []obs.Attr {
	attrs := []obs.Attr{obs.Token("class", awsclient.Classify(err).String())}
	if code := awsclient.Code(err); code != "" {
		attrs = append(attrs, obs.Token("code", code))
	}
	if status := awsclient.Status(err); status != 0 {
		attrs = append(attrs, obs.Int("status", int64(status)))
	}
	return attrs
}

// startServer listens on addr and serves on it until ctx ends. A failure to listen is logged and returns
// false; a server that fails later is logged and calls fail.
func startServer(ctx context.Context, wg *sync.WaitGroup, name, addr string, log *obs.Logger, fail func(),
	serveOn func(context.Context, net.Listener) error,
) bool {
	ln, err := obs.Listen(ctx, addr)
	if err != nil {
		log.Error(ctx, "can't listen on an HTTP address", obs.Token("server", name))
		return false
	}
	if a, ok := ln.Addr().(*net.TCPAddr); ok {
		log.Info(ctx, "listening", obs.Token("server", name), obs.Int("port", int64(a.Port)))
	}
	wg.Go(func() {
		if err := serveOn(ctx, ln); err != nil {
			log.Error(ctx, "HTTP server failed", obs.Token("server", name))
			fail()
		}
	})
	return true
}
