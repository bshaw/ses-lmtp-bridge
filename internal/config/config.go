// SPDX-License-Identifier: MIT

// Package config reads the bridge's settings from the environment and the mailbox map from a YAML file
// (design §4). It's the single source of truth for every setting's name, default and documentation, and it
// validates everything it can without calling AWS, so a bad setting fails before AWS is called. The retention
// checks (design §3.10) need the queues' attributes and run afterwards, at start-up and in --check-config.
//
// Errors name the setting, and cite the mailbox map by line, never by value (design §9 case 32): a value can
// be an address, and a failed parse can echo it.
package config

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/mailbox"
	"github.com/bshaw/ses-lmtp-bridge/internal/sesnotify"
)

// Completion is the completion policy (design §3.7).
type Completion uint8

// Completion policies.
const (
	_ Completion = iota
	// Delete deletes a completed object.
	Delete
	// Retain tags a completed object seslmtp-state=delivered and leaves it to the lifecycle rule.
	Retain
)

// VerdictAction is what happens to a message whose SES spam or virus verdict is FAIL (design §3.8).
type VerdictAction uint8

// Verdict actions.
const (
	_ VerdictAction = iota
	// Deliver delivers the message as usual.
	Deliver
	// DeadLetter sends the whole message to the DLQ with reason virus or spam.
	DeadLetter
	// Drop marks every index dropped by policy.
	Drop
)

// LogLevel is LOG_LEVEL. Package obs maps it to its logger.
type LogLevel uint8

// Log levels.
const (
	_ LogLevel = iota
	LevelDebug
	LevelInfo
	LevelWarn
	LevelError
)

// Config is the validated configuration.
type Config struct {
	QueueURL string // SQS_QUEUE_URL
	DLQURL   string // DLQ_URL
	// Region is AWS_REGION, or the region in the queue URLs when it's unset.
	Region string

	S3LifecycleDays int   // S3_LIFECYCLE_DAYS
	Concurrency     int   // CONCURRENCY
	MaxMessages     int   // MAX_MESSAGES
	MaxMessageBytes int64 // MAX_MESSAGE_BYTES
	LRUSize         int   // LRU_SIZE

	BackoffCap      time.Duration // BACKOFF_CAP
	AWSBackoffCap   time.Duration // AWS_BACKOFF_CAP
	LivenessWindow  time.Duration // LIVENESS_WINDOW
	ShutdownTimeout time.Duration // SHUTDOWN_TIMEOUT
	PostDotTimeout  time.Duration // POST_DOT_TIMEOUT

	Completion  Completion    // COMPLETION_POLICY
	Virus       VerdictAction // VIRUS_VERDICT_POLICY
	Spam        VerdictAction // SPAM_VERDICT_POLICY
	TraceHeader bool          // TRACE_HEADER

	MetricsAddr string   // METRICS_ADDR
	PprofAddr   string   // DEBUG_PPROF; "" is off
	LogLevel    LogLevel // LOG_LEVEL

	// Filter holds S3_BUCKET, S3_KEY_PREFIX and SNS_TOPIC_ARN.
	Filter sesnotify.Filter
	// LMTP is the LMTP client's configuration, already accepted by lmtp.New.
	LMTP lmtp.Config
	// Mailbox is the mailbox map and its settings, already accepted by mailbox.New, which returned Map.
	Mailbox mailbox.Config
	Map     *mailbox.Map
}

// redacted is what a Config prints as. It holds the LMTP client key and the queue URLs, so no formatter,
// logger or encoder may walk it by reflection.
const redacted = "[config]"

// String returns a fixed placeholder.
func (*Config) String() string { return redacted }

// GoString returns a fixed placeholder.
func (*Config) GoString() string { return redacted }

// Format prints a fixed placeholder for every verb.
func (*Config) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// LogValue returns a fixed placeholder.
func (*Config) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON returns a fixed placeholder.
func (*Config) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText returns a fixed placeholder.
func (*Config) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// Source is where Load reads from.
type Source struct {
	// LookupEnv returns an environment variable, like os.LookupEnv.
	LookupEnv func(string) (string, bool)
	// ReadFile reads a file named by a setting, returning at most limit+1 bytes so an oversized file is
	// detected without reading it all.
	ReadFile func(name string, limit int64) ([]byte, error)
}

// OS returns the process environment and file system.
func OS() Source {
	return Source{LookupEnv: os.LookupEnv, ReadFile: readFile}
}

// readFile opens name through an os.Root on its directory: symlinks may not leave that directory, which
// Kubernetes ConfigMap and Secret mounts (links into ..data in the same directory) satisfy.
func readFile(name string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// maxFileSize bounds every file a setting names: the mailbox map, the CA bundle, the certificate and key.
const maxFileSize = 1 << 20

// Errors. A [*SettingError] wraps one of these, or an error from another package that holds no value.
var (
	ErrRequired    = errors.New("is required")
	ErrInteger     = errors.New("must be a whole number")
	ErrRange       = errors.New("is out of range")
	ErrDuration    = errors.New("must be a Go duration such as 30s or 15m")
	ErrBool        = errors.New("must be true or false")
	ErrChoice      = errors.New("is not one of the allowed values")
	ErrQueueURL    = errors.New("must be an https SQS standard queue URL: https://host/<12-digit account>/<name>")
	ErrRegion      = errors.New("must be an AWS region such as eu-west-1")
	ErrAddr        = errors.New("must be host:port with a numeric port")
	ErrLoopback    = errors.New("must be a loopback IP address and port, such as 127.0.0.1:6060")
	ErrFileSize    = errors.New("file is larger than 1 MiB")
	ErrNoCerts     = errors.New("holds no PEM certificate")
	ErrKeyPair     = errors.New("certificate and key don't form a valid pair")
	ErrPair        = errors.New("LMTP_TLS_CERT_FILE and LMTP_TLS_KEY_FILE must be set together")
	ErrGroup       = errors.New("lists a group that isn't an allowed ML-KEM hybrid, or one twice")
	ErrBucket      = errors.New("is not a valid S3 bucket name")
	ErrKeyPrefix   = errors.New("can't prefix an S3 object key")
	ErrTopicARN    = errors.New("is not a valid SNS topic ARN")
	ErrMismatch    = errors.New("disagrees with another setting")
	ErrLMTPConfig  = errors.New("is not accepted by the LMTP client")
	ErrServerName  = errors.New("must be a hostname or an IP address")
	ErrSameQueue   = errors.New("must be a different queue from SQS_QUEUE_URL, in the same account and region")
	ErrLRUBatch    = errors.New("must be at least CONCURRENCY × MAX_MESSAGES")
	ErrLiveness    = errors.New("must be longer than AWS_BACKOFF_CAP plus 20s")
	ErrHalfPostDot = errors.New("must be at most half of POST_DOT_TIMEOUT")
)

// SettingError reports an invalid setting by name, never by value.
type SettingError struct {
	Name string
	Err  error
}

func (e *SettingError) Error() string { return "config: " + e.Name + " " + e.Err.Error() }

func (e *SettingError) Unwrap() error { return e.Err }

// Setting documents one environment variable, for --help and docs/configuration.md.
type Setting struct {
	Name     string
	Default  string // "" for none
	Doc      string
	Required bool
}

// Settings returns every setting in documentation order.
func Settings() []Setting {
	out := make([]Setting, len(settings))
	for i, s := range settings {
		out[i] = Setting{Name: s.name, Default: s.def, Doc: s.doc, Required: s.required}
	}
	return out
}

type setting struct {
	name, def, doc string
	required       bool
	set            func(l *loader, v string) error
}

// Defaults whose value other checks use.
const (
	defaultLRUFloor  = 100
	maxSQSBatch      = 10
	maxVisibility    = 12 * time.Hour
	longPoll         = 20 * time.Second
	defaultDelimiter = "+"
)

var settings = []setting{
	{
		name: "SQS_QUEUE_URL", required: true, doc: "URL of the SQS standard queue (not FIFO) SNS delivers SES notifications to: " +
			"https://<host>/<12-digit account>/<name>.",
		set: func(l *loader, v string) error { return l.queueURL(&l.c.QueueURL, &l.queue, v) },
	},
	{
		name: "DLQ_URL", required: true, doc: "URL of the queue's dead-letter queue, in the same account and region, also its redrive target.",
		set: func(l *loader, v string) error { return l.queueURL(&l.c.DLQURL, &l.dlq, v) },
	},
	{
		name: "AWS_REGION", doc: "AWS region. Derived from the queue URLs when unset; needed when they don't name one.",
		set: func(l *loader, v string) error {
			if !validRegion(v) {
				return ErrRegion
			}
			l.c.Region = v
			return nil
		},
	},
	{
		name: "S3_LIFECYCLE_DAYS", required: true,
		doc: "Days the bucket's lifecycle rule keeps an object (1 to 36,500). Start-up checks it against the queues' retention.",
		set: func(l *loader, v string) error { return intRange(&l.c.S3LifecycleDays, v, 1, 36500) },
	},
	{
		name: "S3_BUCKET", doc: "Only accept notifications for this bucket.",
		set: func(l *loader, v string) error {
			if !sesnotify.ValidBucket(v) {
				return ErrBucket
			}
			l.c.Filter.Bucket = v
			return nil
		},
	},
	{
		name: "S3_KEY_PREFIX", doc: "The S3 action's object key prefix. Set it whenever the rule has one: a key the notification names without " +
			"a prefix gets this one, and a notification stating another is rejected.",
		set: func(l *loader, v string) error {
			if !sesnotify.ValidKeyPrefix(v) {
				return ErrKeyPrefix
			}
			l.c.Filter.KeyPrefix = v
			return nil
		},
	},
	{
		name: "SNS_TOPIC_ARN", doc: "Only accept notifications from this SNS topic.",
		set: func(l *loader, v string) error {
			if !strings.HasPrefix(v, "arn:") || !sesnotify.ValidTopicARN(v) {
				return ErrTopicARN
			}
			l.c.Filter.TopicARN = v
			return nil
		},
	},
	{
		name: "CONCURRENCY", def: "1", doc: "Messages processed at once (1 to 100).",
		set: func(l *loader, v string) error { return intRange(&l.c.Concurrency, v, 1, 100) },
	},
	{
		name: "MAX_MESSAGES", doc: "Messages per ReceiveMessage call (1 to 10). Default: CONCURRENCY, at most 10.",
		set: func(l *loader, v string) error { return intRange(&l.c.MaxMessages, v, 1, maxSQSBatch) },
	},
	{
		name: "MAX_MESSAGE_BYTES", def: "50331648", doc: "Largest object delivered, in bytes (1 to 2^40); larger is too_large. The default, 48 MiB, is SES's " +
			"40 MB limit plus headroom for the headers it adds.",
		set: func(l *loader, v string) error { return int64Range(&l.c.MaxMessageBytes, v, 1, 1<<40) },
	},
	{
		name: "LRU_SIZE", def: "10000",
		doc: "Objects whose progress is remembered in memory: 100 to 10,000,000, and at least CONCURRENCY × MAX_MESSAGES.",
		set: func(l *loader, v string) error { return intRange(&l.c.LRUSize, v, defaultLRUFloor, 10_000_000) },
	},
	{
		name: "BACKOFF_CAP", def: "15m", doc: "Longest backoff after a temporary failure (1s to 12h).",
		set: func(l *loader, v string) error { return durRange(&l.c.BackoffCap, v, time.Second, maxVisibility) },
	},
	{
		name: "AWS_BACKOFF_CAP", def: "1m", doc: "Longest backoff after an AWS error (1s to 15m).",
		set: func(l *loader, v string) error {
			return durRange(&l.c.AWSBackoffCap, v, time.Second, 15*time.Minute)
		},
	},
	{
		name: "LIVENESS_WINDOW", def: "10m",
		doc: "/healthz fails when neither a ReceiveMessage call nor a visibility extension has succeeded for this long " +
			"(1m to 24h, and longer than AWS_BACKOFF_CAP + 20s).",
		set: func(l *loader, v string) error { return durRange(&l.c.LivenessWindow, v, time.Minute, 24*time.Hour) },
	},
	{
		name: "SHUTDOWN_TIMEOUT", def: "25s", doc: "Time to finish the message in flight after SIGTERM (1s to 1h).",
		set: func(l *loader, v string) error { return durRange(&l.c.ShutdownTimeout, v, time.Second, time.Hour) },
	},
	{
		name: "POST_DOT_TIMEOUT", def: "20s",
		doc: "Time to read the LMTP replies after the final dot and record the results, even during shutdown (2s to 1h).",
		set: func(l *loader, v string) error { return durRange(&l.c.PostDotTimeout, v, 2*time.Second, time.Hour) },
	},
	{
		name: "COMPLETION_POLICY", def: "delete", doc: "delete removes a completed object (every recipient delivered or dropped by policy); retain tags it " +
			"seslmtp-state=delivered and leaves it to the lifecycle rule.",
		set: func(l *loader, v string) error {
			return choice(&l.c.Completion, v, map[string]Completion{"delete": Delete, "retain": Retain})
		},
	},
	{
		name: "VIRUS_VERDICT_POLICY", def: "dlq", doc: "Virus verdict FAIL: dlq, deliver or drop.",
		set: func(l *loader, v string) error {
			return choice(&l.c.Virus, v, map[string]VerdictAction{"dlq": DeadLetter, "deliver": Deliver, "drop": Drop})
		},
	},
	{
		name: "SPAM_VERDICT_POLICY", def: "deliver", doc: "Spam verdict FAIL: deliver or dlq.",
		set: func(l *loader, v string) error {
			return choice(&l.c.Spam, v, map[string]VerdictAction{"deliver": Deliver, "dlq": DeadLetter})
		},
	},
	{
		name: "TRACE_HEADER", def: "false", doc: "Add X-SES-Bridge-Id: <SES message ID> to delivered messages.",
		set: func(l *loader, v string) error { return boolean(&l.c.TraceHeader, v) },
	},
	{
		name: "CONFIG_FILE", required: true, doc: "Path of the YAML mailbox map.",
		set: func(l *loader, v string) error { l.mapFile = v; return nil },
	},
	{
		name: "UNKNOWN_RECIPIENT_POLICY", def: "deliver_known",
		doc: "Recipients the map doesn't know: deliver_known delivers the rest and sends these to the DLQ; dlq sends the " +
			"whole message to the DLQ, delivering no one; drop (discouraged) drops them.",
		set: func(l *loader, v string) error {
			p, err := mailbox.ParsePolicy(v)
			if err != nil {
				return ErrChoice
			}
			l.c.Mailbox.Unknown = p
			return nil
		},
	},
	{
		name: "SUBADDRESS_DELIMITER", def: defaultDelimiter,
		doc: "Subaddress delimiter characters, from !#$%&'*+-/=?^_`{|}~, or none to turn subaddressing off. " +
			"The LMTP server must cut at each too.",
		set: (*loader).delimiters,
	},
	{
		name: "PRESERVE_DETAIL", def: "true", doc: "Re-attach a recipient's subaddress detail to its target.",
		set: func(l *loader, v string) error { return boolean(&l.c.Mailbox.PreserveDetail, v) },
	},
	{
		name: "LOCAL_PART_CASE_SENSITIVE", def: "false", doc: "Compare local parts exactly instead of ignoring ASCII case.",
		set: func(l *loader, v string) error { return boolean(&l.c.Mailbox.Key.CaseSensitiveLocal, v) },
	},
	{
		name: "DEDUPE", def: "true", doc: "Deliver once to recipients that resolve to the same RCPT TO address.",
		set: func(l *loader, v string) error { return boolean(&l.c.Mailbox.Dedupe, v) },
	},
	{
		name: "LMTP_ADDR", required: true, doc: "LMTP server host:port. Always TLS.",
		set: func(l *loader, v string) error {
			if !validAddr(v, false) {
				return ErrAddr
			}
			l.c.LMTP.Addr = v
			return nil
		},
	},
	{
		name: "LMTP_TLS_MODE", def: "tls", doc: "tls (implicit TLS) or starttls.",
		set: func(l *loader, v string) error {
			return choice(&l.c.LMTP.Mode, v, map[string]lmtp.TLSMode{"tls": lmtp.ImplicitTLS, "starttls": lmtp.StartTLS})
		},
	},
	{
		name: "LMTP_TLS_CA_FILE", doc: "PEM CA bundle that verifies the LMTP server. Default: the system roots.",
		set: (*loader).caFile,
	},
	{
		name: "LMTP_TLS_SERVER_NAME", doc: "Name or IP address verified in the LMTP server's certificate. Default: the LMTP_ADDR host.",
		set: func(l *loader, v string) error {
			if net.ParseIP(v) == nil && !validHostname(v) {
				return ErrServerName
			}
			l.c.LMTP.ServerName = v
			return nil
		},
	},
	{
		name: "LMTP_TLS_GROUPS", def: "X25519MLKEM768",
		doc: "Comma-separated key exchanges: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. Nothing else is accepted.",
		set: (*loader).groups,
	},
	{
		name: "LMTP_TLS_CERT_FILE", doc: "PEM client certificate, with LMTP_TLS_KEY_FILE.",
		set: func(l *loader, v string) error { l.certFile = v; return nil },
	},
	{
		name: "LMTP_TLS_KEY_FILE", doc: "PEM client key, with LMTP_TLS_CERT_FILE.",
		set: func(l *loader, v string) error { l.keyFile = v; return nil },
	},
	{
		name: "LMTP_HELO_NAME", def: "localhost", doc: "Domain sent in LHLO.",
		set: func(l *loader, v string) error { l.c.LMTP.HeloName = v; return nil },
	},
	{
		name: "LMTP_CONNECT_TIMEOUT", def: "10s", doc: "LMTP TCP connect and TLS handshake timeout (1s to 1h).",
		set: func(l *loader, v string) error { return durRange(&l.c.LMTP.ConnectTimeout, v, time.Second, time.Hour) },
	},
	{
		name: "LMTP_COMMAND_TIMEOUT", def: "30s", doc: "Timeout for each LMTP command and its reply (1s to 1h).",
		set: func(l *loader, v string) error { return durRange(&l.c.LMTP.CommandTimeout, v, time.Second, time.Hour) },
	},
	{
		name: "LMTP_DATA_TIMEOUT", def: "60s",
		doc: "Base timeout for sending a message, plus its size over LMTP_MIN_DATA_RATE (1s to 1h).",
		set: func(l *loader, v string) error { return durRange(&l.c.LMTP.DataTimeout, v, time.Second, time.Hour) },
	},
	{
		name: "LMTP_MIN_DATA_RATE", def: "65536", doc: "Slowest send rate allowed, in bytes per second (1 to 2^40).",
		set: func(l *loader, v string) error { return int64Range(&l.c.LMTP.MinDataRate, v, 1, 1<<40) },
	},
	{
		name: "LMTP_POST_DOT_TIMEOUT", def: "10s",
		doc: "Time to read the LMTP replies after the final dot. At most half of POST_DOT_TIMEOUT.",
		set: func(l *loader, v string) error { return durRange(&l.c.LMTP.PostDotTimeout, v, time.Second, time.Hour) },
	},
	{
		name: "QUOTA_POLICY", def: "temporary", doc: "A 5xx over-quota reply: temporary (retried) or permanent (DLQ, reason quota). A 4xx is always temporary.",
		set: func(l *loader, v string) error {
			return choice(&l.c.LMTP.QuotaPermanent, v, map[string]bool{"temporary": false, "permanent": true})
		},
	},
	{
		name: "METRICS_ADDR", def: ":9090", doc: "Listen address for /metrics, /healthz and /readyz.",
		set: func(l *loader, v string) error {
			if !validAddr(v, true) {
				return ErrAddr
			}
			l.c.MetricsAddr = v
			return nil
		},
	},
	{
		name: "DEBUG_PPROF", doc: "Loopback address for pprof, such as 127.0.0.1:6060. Off when unset.",
		set: func(l *loader, v string) error {
			host, _, _ := net.SplitHostPort(v)
			if ip := net.ParseIP(host); !validAddr(v, false) || ip == nil || !ip.IsLoopback() {
				return ErrLoopback
			}
			l.c.PprofAddr = v
			return nil
		},
	},
	{
		name: "LOG_LEVEL", def: "info", doc: "debug, info, warn or error.",
		set: func(l *loader, v string) error {
			return choice(&l.c.LogLevel, v,
				map[string]LogLevel{"debug": LevelDebug, "info": LevelInfo, "warn": LevelWarn, "error": LevelError})
		},
	},
}

type loader struct {
	src     Source
	c       Config
	errs    []error
	queue   queueRef
	dlq     queueRef
	mapFile string

	certFile, keyFile string
}

// Load reads and validates the configuration. On failure it returns every error it found, joined.
func Load(src Source) (*Config, error) {
	l := &loader{src: src}
	for _, s := range settings {
		v, ok := src.LookupEnv(s.name)
		if !ok || v == "" { // empty is unset, as for S3_KEY_PREFIX (design §4)
			if s.required {
				l.fail(s.name, ErrRequired)
				continue
			}
			v = s.def
		}
		if v != "" {
			l.fail(s.name, s.set(l, v))
		}
	}
	l.crossChecks()
	l.clientCert()
	l.lmtp()
	l.mailboxMap()
	if len(l.errs) > 0 {
		return nil, errors.Join(l.errs...)
	}
	return &l.c, nil
}

func (l *loader) fail(name string, err error) {
	if err != nil {
		l.errs = append(l.errs, &SettingError{Name: name, Err: err})
	}
}

func (l *loader) crossChecks() {
	c := &l.c
	if c.MaxMessages == 0 {
		c.MaxMessages = min(c.Concurrency, maxSQSBatch)
	}
	if c.Concurrency > 0 && c.LRUSize > 0 && c.LRUSize < c.Concurrency*c.MaxMessages {
		l.fail("LRU_SIZE", ErrLRUBatch)
	}
	if c.LivenessWindow > 0 && c.AWSBackoffCap > 0 && c.LivenessWindow <= c.AWSBackoffCap+longPoll {
		l.fail("LIVENESS_WINDOW", ErrLiveness)
	}
	if c.PostDotTimeout > 0 && c.LMTP.PostDotTimeout > c.PostDotTimeout/2 {
		l.fail("LMTP_POST_DOT_TIMEOUT", ErrHalfPostDot)
	}
	l.region()
}

// region checks that both queues are in one account and region, and settles the region.
func (l *loader) region() {
	q, d := l.queue, l.dlq
	if q.raw == "" || d.raw == "" {
		return // already reported
	}
	// A DLQ is in its queue's account and region, so the same name there is the same queue, however the
	// URLs spell the host. A host that names no region (a VPC endpoint, an emulator) matches any.
	if q.account != d.account || q.name == d.name || (q.region != "" && d.region != "" && q.region != d.region) {
		l.fail("DLQ_URL", ErrSameQueue)
		return
	}
	named := cmp.Or(q.region, d.region)
	switch {
	case l.c.Region == "" && named == "":
		l.fail("AWS_REGION", ErrRequired)
	case l.c.Region == "":
		l.c.Region = named
	case named != "" && named != l.c.Region:
		l.fail("AWS_REGION", ErrMismatch)
	}
}

// delimiters checks SUBADDRESS_DELIMITER on its own, so it's reported even when the map can't be read:
// mailbox.New checks delimiters before anything else, so with no entries ErrEmpty means they passed.
func (l *loader) delimiters(v string) error {
	if v == "none" {
		v = ""
	}
	_, err := mailbox.New(mailbox.Config{Key: address.KeyOptions{Delimiters: v}, Unknown: mailbox.DeliverKnown})
	if errors.Is(err, mailbox.ErrDelimiter) {
		return mailbox.ErrDelimiter
	}
	l.c.Mailbox.Key.Delimiters = v
	return nil
}

func (l *loader) caFile(v string) error {
	b, err := l.read(v)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return ErrNoCerts
	}
	l.c.LMTP.RootCAs = pool
	return nil
}

func (l *loader) clientCert() {
	switch {
	case l.certFile == "" && l.keyFile == "":
		return
	case l.certFile == "" || l.keyFile == "":
		l.fail("LMTP_TLS_CERT_FILE", ErrPair)
		return
	}
	cert, err := l.read(l.certFile)
	if err != nil {
		l.fail("LMTP_TLS_CERT_FILE", err)
	}
	key, kerr := l.read(l.keyFile)
	if kerr != nil {
		l.fail("LMTP_TLS_KEY_FILE", kerr)
	}
	if err != nil || kerr != nil {
		return
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		l.fail("LMTP_TLS_CERT_FILE", ErrKeyPair) // the parser's text can quote PEM
		return
	}
	l.c.LMTP.Certificates = []tls.Certificate{pair}
}

// read reads a file a setting names. Errors keep only the system error, not the path.
func (l *loader) read(name string) ([]byte, error) {
	b, err := l.src.ReadFile(name, maxFileSize)
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return nil, pe.Err
	}
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileSize {
		return nil, ErrFileSize
	}
	return b, nil
}

func (l *loader) groups(v string) error {
	byName := make(map[string]tls.CurveID, len(lmtp.AllowedGroups))
	for _, g := range lmtp.AllowedGroups {
		byName[g.String()] = g
	}
	var out []tls.CurveID
	for name := range strings.SplitSeq(v, ",") {
		g, ok := byName[strings.TrimSpace(name)]
		if !ok {
			return ErrGroup
		}
		delete(byName, g.String()) // a repeat is an error
		out = append(out, g)
	}
	l.c.LMTP.Groups = out
	return nil
}

// lmtp asks the LMTP client to accept its configuration, when every LMTP setting parsed.
func (l *loader) lmtp() {
	for _, e := range l.errs {
		if se, ok := errors.AsType[*SettingError](e); ok && strings.HasPrefix(se.Name, "LMTP_") {
			return
		}
	}
	if _, err := lmtp.New(l.c.LMTP); err != nil {
		name := "LMTP_*" // every LMTP setting parsed, so this is a rule only lmtp.New knows
		if errors.Is(err, lmtp.ErrConfigHelo) {
			name = "LMTP_HELO_NAME"
		}
		l.fail(name, ErrLMTPConfig)
	}
}

// failed reports whether any of the named settings has already failed.
func (l *loader) failed(names ...string) bool {
	for _, e := range l.errs {
		if se, ok := errors.AsType[*SettingError](e); ok && slices.Contains(names, se.Name) {
			return true
		}
	}
	return false
}

func (l *loader) mailboxMap() {
	if l.mapFile == "" {
		return
	}
	b, err := l.read(l.mapFile)
	if err != nil {
		l.fail("CONFIG_FILE", err)
		return
	}
	m, err := parseMap(b)
	if err != nil {
		l.errs = append(l.errs, err)
		return
	}
	l.c.Mailbox.Mailboxes, l.c.Mailbox.Domains = m.mailboxes, m.domains
	if l.failed("UNKNOWN_RECIPIENT_POLICY", "SUBADDRESS_DELIMITER") {
		return // already reported
	}
	mm, err := mailbox.New(l.c.Mailbox)
	switch ee, ok := errors.AsType[*mailbox.EntryError](err); {
	case err == nil:
		l.c.Map = mm
	case ok:
		l.errs = append(l.errs, m.entryError(ee))
	default:
		l.fail("CONFIG_FILE", err)
	}
}

func intRange(dst *int, v string, lo, hi int) error {
	n, err := strconv.Atoi(v)
	switch {
	case err != nil:
		return ErrInteger
	case n < lo || n > hi:
		return ErrRange
	}
	*dst = n
	return nil
}

func int64Range(dst *int64, v string, lo, hi int64) error {
	n, err := strconv.ParseInt(v, 10, 64)
	switch {
	case err != nil:
		return ErrInteger
	case n < lo || n > hi:
		return ErrRange
	}
	*dst = n
	return nil
}

func durRange(dst *time.Duration, v string, lo, hi time.Duration) error {
	d, err := time.ParseDuration(v)
	switch {
	case err != nil:
		return ErrDuration
	case d < lo || d > hi:
		return ErrRange
	}
	*dst = d
	return nil
}

func boolean(dst *bool, v string) error {
	if choice(dst, v, map[string]bool{"true": true, "false": false}) != nil {
		return ErrBool
	}
	return nil
}

func choice[T any](dst *T, v string, options map[string]T) error {
	t, ok := options[v]
	if !ok {
		return ErrChoice
	}
	*dst = t
	return nil
}

// validHostname accepts a domain of LDH labels, each 1 to 63 characters, not starting or ending with a hyphen.
func validHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !isAlnum(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

// validAddr accepts host:port with a numeric port from 1 to 65535; the host may be empty only if emptyHost.
func validAddr(v string, emptyHost bool) bool {
	host, port, err := net.SplitHostPort(v)
	if err != nil || (host == "" && !emptyHost) || strings.ContainsAny(host, " /") {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == port
}
