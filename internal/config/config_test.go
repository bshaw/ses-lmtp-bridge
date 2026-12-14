// SPDX-License-Identifier: MIT

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/mailbox"
)

const (
	testQueue = "https://sqs.eu-west-1.amazonaws.com/123456789012/mail"
	testDLQ   = "https://sqs.eu-west-1.amazonaws.com/123456789012/mail-dlq"
	testMap   = `mailboxes:
  "alice@example.com": "alice@example.com"
  postmaster@example.com: alice@example.com
domains:
  "example.net": "bob+lists@example.com"
`
)

// fake is an environment and a file system.
type fake struct {
	env   map[string]string
	files map[string][]byte
}

func newFake(overrides ...string) *fake {
	f := &fake{
		env: map[string]string{
			"SQS_QUEUE_URL":     testQueue,
			"DLQ_URL":           testDLQ,
			"S3_LIFECYCLE_DAYS": "45",
			"LMTP_ADDR":         "dovecot.mail.svc:24",
			"CONFIG_FILE":       "/etc/bridge/map.yaml",
		},
		files: map[string][]byte{"/etc/bridge/map.yaml": []byte(testMap)},
	}
	for i := 0; i+1 < len(overrides); i += 2 {
		f.env[overrides[i]] = overrides[i+1]
	}
	return f
}

func (f *fake) source() Source {
	return Source{
		LookupEnv: func(k string) (string, bool) { v, ok := f.env[k]; return v, ok },
		ReadFile: func(name string, limit int64) ([]byte, error) {
			b, ok := f.files[name]
			if !ok {
				return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
			}
			return b[:min(int64(len(b)), limit+1)], nil
		},
	}
}

func (f *fake) load(t *testing.T) *Config {
	t.Helper()
	c, err := Load(f.source())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func TestDefaults(t *testing.T) {
	t.Parallel()
	c := newFake().load(t)
	checks := []struct {
		name      string
		got, want any
	}{
		{"Region", c.Region, "eu-west-1"},
		{"Concurrency", c.Concurrency, 1},
		{"MaxMessages", c.MaxMessages, 1},
		{"MaxMessageBytes", c.MaxMessageBytes, int64(48 << 20)},
		{"LRUSize", c.LRUSize, 10000},
		{"BackoffCap", c.BackoffCap, 15 * time.Minute},
		{"AWSBackoffCap", c.AWSBackoffCap, time.Minute},
		{"LivenessWindow", c.LivenessWindow, 10 * time.Minute},
		{"ShutdownTimeout", c.ShutdownTimeout, 25 * time.Second},
		{"PostDotTimeout", c.PostDotTimeout, 20 * time.Second},
		{"Completion", c.Completion, Delete},
		{"Virus", c.Virus, DeadLetter},
		{"Spam", c.Spam, Deliver},
		{"TraceHeader", c.TraceHeader, false},
		{"MetricsAddr", c.MetricsAddr, ":9090"},
		{"PprofAddr", c.PprofAddr, ""},
		{"LogLevel", c.LogLevel, LevelInfo},
		{"Filter.Bucket", c.Filter.Bucket, ""},
		{"Filter.KeyPrefix", c.Filter.KeyPrefix, ""},
		{"Filter.TopicARN", c.Filter.TopicARN, ""},
		{"LMTP.Addr", c.LMTP.Addr, "dovecot.mail.svc:24"},
		{"LMTP.Mode", c.LMTP.Mode, lmtp.ImplicitTLS},
		{"LMTP.RootCAs", c.LMTP.RootCAs == nil, true},
		{"LMTP.ServerName", c.LMTP.ServerName, ""},
		{"LMTP.Groups", slices.Equal(c.LMTP.Groups, []tls.CurveID{tls.X25519MLKEM768}), true},
		{"LMTP.Certificates", len(c.LMTP.Certificates), 0},
		{"LMTP.HeloName", c.LMTP.HeloName, "localhost"},
		{"LMTP.ConnectTimeout", c.LMTP.ConnectTimeout, 10 * time.Second},
		{"LMTP.CommandTimeout", c.LMTP.CommandTimeout, 30 * time.Second},
		{"LMTP.DataTimeout", c.LMTP.DataTimeout, time.Minute},
		{"LMTP.MinDataRate", c.LMTP.MinDataRate, int64(65536)},
		{"LMTP.PostDotTimeout", c.LMTP.PostDotTimeout, 10 * time.Second},
		{"LMTP.QuotaPermanent", c.LMTP.QuotaPermanent, false},
		{"Mailbox.Unknown", c.Mailbox.Unknown, mailbox.DeliverKnown},
		{"Mailbox.Key.Delimiters", c.Mailbox.Key.Delimiters, "+"},
		{"Mailbox.Key.CaseSensitiveLocal", c.Mailbox.Key.CaseSensitiveLocal, false},
		{"Mailbox.PreserveDetail", c.Mailbox.PreserveDetail, true},
		{"Mailbox.Dedupe", c.Mailbox.Dedupe, true},
		{"Map", c.Map != nil, true},
		{"S3LifecycleDays", c.S3LifecycleDays, 45},
	}
	for _, ch := range checks {
		if ch.got != ch.want {
			t.Errorf("%s = %v, want %v", ch.name, ch.got, ch.want)
		}
	}
	if len(c.Mailbox.Mailboxes) != 2 || len(c.Mailbox.Domains) != 1 {
		t.Fatalf("entries: %d mailboxes, %d domains", len(c.Mailbox.Mailboxes), len(c.Mailbox.Domains))
	}
	// File order is kept, and quoted and plain scalars read the same.
	if c.Mailbox.Mailboxes[0].Source != "alice@example.com" || c.Mailbox.Mailboxes[1].Source != "postmaster@example.com" ||
		c.Mailbox.Mailboxes[1].Target != "alice@example.com" || c.Mailbox.Domains[0].Target != "bob+lists@example.com" {
		t.Error("entries not read in file order")
	}
}

func TestEverySetting(t *testing.T) {
	t.Parallel()
	ca, cert, key := testPEM(t)
	f := newFake(
		"AWS_REGION", "eu-west-1",
		"S3_BUCKET", "Legacy_Bucket.1",
		"S3_KEY_PREFIX", "mail/",
		"SNS_TOPIC_ARN", "arn:aws:sns:eu-west-1:123456789012:ses-in",
		"CONCURRENCY", "20",
		"MAX_MESSAGES", "5",
		"MAX_MESSAGE_BYTES", "1048576",
		"LRU_SIZE", "100",
		"BACKOFF_CAP", "5m",
		"AWS_BACKOFF_CAP", "30s",
		"LIVENESS_WINDOW", "60s",
		"SHUTDOWN_TIMEOUT", "40s",
		"POST_DOT_TIMEOUT", "30s",
		"COMPLETION_POLICY", "retain",
		"VIRUS_VERDICT_POLICY", "drop",
		"SPAM_VERDICT_POLICY", "dlq",
		"TRACE_HEADER", "true",
		"UNKNOWN_RECIPIENT_POLICY", "dlq",
		"SUBADDRESS_DELIMITER", "+-",
		"PRESERVE_DETAIL", "false",
		"LOCAL_PART_CASE_SENSITIVE", "true",
		"DEDUPE", "false",
		"LMTP_TLS_MODE", "starttls",
		"LMTP_TLS_CA_FILE", "/tls/ca.pem",
		"LMTP_TLS_SERVER_NAME", "mx.example.com",
		"LMTP_TLS_GROUPS", "SecP384r1MLKEM1024, X25519MLKEM768",
		"LMTP_TLS_CERT_FILE", "/tls/client.pem",
		"LMTP_TLS_KEY_FILE", "/tls/client.key",
		"LMTP_HELO_NAME", "bridge.example.com",
		"LMTP_CONNECT_TIMEOUT", "3s",
		"LMTP_COMMAND_TIMEOUT", "4s",
		"LMTP_DATA_TIMEOUT", "5s",
		"LMTP_MIN_DATA_RATE", "1024",
		"LMTP_POST_DOT_TIMEOUT", "15s",
		"QUOTA_POLICY", "permanent",
		"METRICS_ADDR", "0.0.0.0:9191",
		"DEBUG_PPROF", "[::1]:6060",
		"LOG_LEVEL", "debug",
	)
	f.files["/tls/ca.pem"], f.files["/tls/client.pem"], f.files["/tls/client.key"] = ca, cert, key
	c := f.load(t)
	checks := []struct {
		name      string
		got, want any
	}{
		{"Filter.Bucket", c.Filter.Bucket, "Legacy_Bucket.1"},
		{"Filter.KeyPrefix", c.Filter.KeyPrefix, "mail/"},
		{"Filter.TopicARN", c.Filter.TopicARN, "arn:aws:sns:eu-west-1:123456789012:ses-in"},
		{"Concurrency", c.Concurrency, 20},
		{"MaxMessages", c.MaxMessages, 5},
		{"MaxMessageBytes", c.MaxMessageBytes, int64(1 << 20)},
		{"LRUSize", c.LRUSize, 100},
		{"BackoffCap", c.BackoffCap, 5 * time.Minute},
		{"AWSBackoffCap", c.AWSBackoffCap, 30 * time.Second},
		{"LivenessWindow", c.LivenessWindow, time.Minute},
		{"ShutdownTimeout", c.ShutdownTimeout, 40 * time.Second},
		{"PostDotTimeout", c.PostDotTimeout, 30 * time.Second},
		{"Completion", c.Completion, Retain},
		{"Virus", c.Virus, Drop},
		{"Spam", c.Spam, DeadLetter},
		{"TraceHeader", c.TraceHeader, true},
		{"MetricsAddr", c.MetricsAddr, "0.0.0.0:9191"},
		{"PprofAddr", c.PprofAddr, "[::1]:6060"},
		{"LogLevel", c.LogLevel, LevelDebug},
		{"LMTP.Mode", c.LMTP.Mode, lmtp.StartTLS},
		{"LMTP.RootCAs", c.LMTP.RootCAs != nil, true},
		{"LMTP.ServerName", c.LMTP.ServerName, "mx.example.com"},
		{"LMTP.Groups", slices.Equal(c.LMTP.Groups, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}), true},
		{"LMTP.Certificates", len(c.LMTP.Certificates), 1},
		{"LMTP.HeloName", c.LMTP.HeloName, "bridge.example.com"},
		{"LMTP.ConnectTimeout", c.LMTP.ConnectTimeout, 3 * time.Second},
		{"LMTP.CommandTimeout", c.LMTP.CommandTimeout, 4 * time.Second},
		{"LMTP.DataTimeout", c.LMTP.DataTimeout, 5 * time.Second},
		{"LMTP.MinDataRate", c.LMTP.MinDataRate, int64(1024)},
		{"LMTP.PostDotTimeout", c.LMTP.PostDotTimeout, 15 * time.Second},
		{"LMTP.QuotaPermanent", c.LMTP.QuotaPermanent, true},
		{"Mailbox.Unknown", c.Mailbox.Unknown, mailbox.DLQ},
		{"Mailbox.Key.Delimiters", c.Mailbox.Key.Delimiters, "+-"},
		{"Mailbox.Key.CaseSensitiveLocal", c.Mailbox.Key.CaseSensitiveLocal, true},
		{"Mailbox.PreserveDetail", c.Mailbox.PreserveDetail, false},
		{"Mailbox.Dedupe", c.Mailbox.Dedupe, false},
	}
	for _, ch := range checks {
		if ch.got != ch.want {
			t.Errorf("%s = %v, want %v", ch.name, ch.got, ch.want)
		}
	}
	// Every setting in the table was set to something other than its default here, apart from the
	// five required ones listed below.
	same := []string{"SQS_QUEUE_URL", "DLQ_URL", "S3_LIFECYCLE_DAYS", "LMTP_ADDR", "CONFIG_FILE"}
	for _, s := range Settings() {
		if _, ok := f.env[s.Name]; !ok && !slices.Contains(same, s.Name) {
			t.Errorf("%s not exercised", s.Name)
		}
	}
}

func TestEmptyIsUnset(t *testing.T) {
	t.Parallel()
	c := newFake("CONCURRENCY", "", "S3_KEY_PREFIX", "", "LOG_LEVEL", "").load(t)
	if c.Concurrency != 1 || c.Filter.KeyPrefix != "" || c.LogLevel != LevelInfo {
		t.Error("an empty value didn't fall back to the default")
	}
}

func TestMaxMessagesDefault(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ concurrency, want string }{{"3", "3"}, {"10", "10"}, {"11", "10"}, {"100", "10"}} {
		c := newFake("CONCURRENCY", tc.concurrency, "LRU_SIZE", "1000").load(t)
		if got := c.MaxMessages; strconv.Itoa(got) != tc.want {
			t.Errorf("CONCURRENCY=%s: MaxMessages = %d, want %s", tc.concurrency, got, tc.want)
		}
	}
}

// secret is a value no error may quote.
const secret = "zq7canary"

func TestErrors(t *testing.T) {
	t.Parallel()
	ca, cert, key := testPEM(t)
	_, otherCert, _ := testPEM(t)
	tests := []struct {
		name    string
		env     []string
		files   map[string][]byte
		setting string
		want    error
	}{
		{"missing queue", []string{"SQS_QUEUE_URL", ""}, nil, "SQS_QUEUE_URL", ErrRequired},
		{"missing dlq", []string{"DLQ_URL", ""}, nil, "DLQ_URL", ErrRequired},
		{"missing lifecycle", []string{"S3_LIFECYCLE_DAYS", ""}, nil, "S3_LIFECYCLE_DAYS", ErrRequired},
		{"missing lmtp", []string{"LMTP_ADDR", ""}, nil, "LMTP_ADDR", ErrRequired},
		{"missing map", []string{"CONFIG_FILE", ""}, nil, "CONFIG_FILE", ErrRequired},

		{"http queue", []string{"SQS_QUEUE_URL", "http://sqs.eu-west-1.amazonaws.com/123456789012/" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue no host", []string{"SQS_QUEUE_URL", "https:///123456789012/" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue user", []string{"SQS_QUEUE_URL", "https://u@sqs.eu-west-1.amazonaws.com/123456789012/" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue query", []string{"SQS_QUEUE_URL", testQueue + "?" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue empty query", []string{"SQS_QUEUE_URL", testQueue + "?"}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue fragment", []string{"SQS_QUEUE_URL", testQueue + "#" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue escaped", []string{"SQS_QUEUE_URL", "https://sqs.eu-west-1.amazonaws.com/123456789012/a%2F" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue opaque", []string{"SQS_QUEUE_URL", "https:" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue bad url", []string{"SQS_QUEUE_URL", "https://[" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue short account", []string{"SQS_QUEUE_URL", "https://sqs.eu-west-1.amazonaws.com/12345678901/" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue letter account", []string{"SQS_QUEUE_URL", "https://sqs.eu-west-1.amazonaws.com/12345678901x/" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue fifo", []string{"SQS_QUEUE_URL", testQueue + secret + ".fifo"}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue no name", []string{"SQS_QUEUE_URL", "https://sqs.eu-west-1.amazonaws.com/123456789012/"}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue long name", []string{"SQS_QUEUE_URL", "https://sqs.eu-west-1.amazonaws.com/123456789012/" + strings.Repeat("a", 81)}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue extra path", []string{"SQS_QUEUE_URL", testQueue + "/" + secret}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"queue no slash", []string{"SQS_QUEUE_URL", "https://sqs.eu-west-1.amazonaws.com"}, nil, "SQS_QUEUE_URL", ErrQueueURL},
		{"dlq same as queue", []string{"DLQ_URL", testQueue}, nil, "DLQ_URL", ErrSameQueue},
		{"dlq same queue legacy host", []string{"DLQ_URL", "https://eu-west-1.queue.amazonaws.com/123456789012/mail"}, nil, "DLQ_URL", ErrSameQueue},
		{"dlq same queue host case", []string{"SQS_QUEUE_URL", "https://localhost:4566/123456789012/mail", "DLQ_URL", "https://LOCALHOST:4566/123456789012/mail", "AWS_REGION", "eu-west-1"}, nil, "DLQ_URL", ErrSameQueue},
		{"dlq same queue port", []string{"SQS_QUEUE_URL", "https://vpce.example.com/123456789012/mail", "DLQ_URL", "https://vpce.example.com:443/123456789012/mail", "AWS_REGION", "eu-west-1"}, nil, "DLQ_URL", ErrSameQueue},
		{"dlq other account", []string{"DLQ_URL", "https://sqs.eu-west-1.amazonaws.com/210987654321/mail-dlq"}, nil, "DLQ_URL", ErrSameQueue},
		{"dlq other region", []string{"DLQ_URL", "https://sqs.eu-west-2.amazonaws.com/123456789012/mail-dlq"}, nil, "DLQ_URL", ErrSameQueue},
		{"case 51: region unknown", []string{"SQS_QUEUE_URL", "https://localhost:4566/123456789012/mail", "DLQ_URL", "https://localhost:4566/123456789012/dlq"}, nil, "AWS_REGION", ErrRequired},
		{"case 51: region mismatch", []string{"AWS_REGION", "us-east-1"}, nil, "AWS_REGION", ErrMismatch},
		{"region shape", []string{"AWS_REGION", secret}, nil, "AWS_REGION", ErrRegion},
		{"region upper", []string{"AWS_REGION", "EU-west-1"}, nil, "AWS_REGION", ErrRegion},
		{"region no number", []string{"AWS_REGION", "eu-west-x"}, nil, "AWS_REGION", ErrRegion},
		{"region empty word", []string{"AWS_REGION", "eu--1"}, nil, "AWS_REGION", ErrRegion},
		{"region long", []string{"AWS_REGION", "eu-" + strings.Repeat("w", 30) + "-1"}, nil, "AWS_REGION", ErrRegion},

		{"lifecycle text", []string{"S3_LIFECYCLE_DAYS", secret}, nil, "S3_LIFECYCLE_DAYS", ErrInteger},
		{"lifecycle zero", []string{"S3_LIFECYCLE_DAYS", "0"}, nil, "S3_LIFECYCLE_DAYS", ErrRange},
		{"lifecycle huge", []string{"S3_LIFECYCLE_DAYS", "36501"}, nil, "S3_LIFECYCLE_DAYS", ErrRange},
		{"bucket", []string{"S3_BUCKET", secret + "/x"}, nil, "S3_BUCKET", ErrBucket},
		{"key prefix", []string{"S3_KEY_PREFIX", secret + "\x01"}, nil, "S3_KEY_PREFIX", ErrKeyPrefix},
		{"topic not arn", []string{"SNS_TOPIC_ARN", secret}, nil, "SNS_TOPIC_ARN", ErrTopicARN},
		{"topic space", []string{"SNS_TOPIC_ARN", "arn:" + secret + " x"}, nil, "SNS_TOPIC_ARN", ErrTopicARN},
		{"concurrency zero", []string{"CONCURRENCY", "0"}, nil, "CONCURRENCY", ErrRange},
		{"concurrency big", []string{"CONCURRENCY", "101"}, nil, "CONCURRENCY", ErrRange},
		{"max messages", []string{"MAX_MESSAGES", "11"}, nil, "MAX_MESSAGES", ErrRange},
		{"max bytes text", []string{"MAX_MESSAGE_BYTES", secret}, nil, "MAX_MESSAGE_BYTES", ErrInteger},
		{"max bytes zero", []string{"MAX_MESSAGE_BYTES", "0"}, nil, "MAX_MESSAGE_BYTES", ErrRange},
		{"case 52: lru floor", []string{"LRU_SIZE", "99"}, nil, "LRU_SIZE", ErrRange},
		{"case 52: lru below batch", []string{"CONCURRENCY", "20", "MAX_MESSAGES", "10", "LRU_SIZE", "199"}, nil, "LRU_SIZE", ErrLRUBatch},
		{"backoff text", []string{"BACKOFF_CAP", secret}, nil, "BACKOFF_CAP", ErrDuration},
		{"backoff big", []string{"BACKOFF_CAP", "12h1s"}, nil, "BACKOFF_CAP", ErrRange},
		{"aws backoff small", []string{"AWS_BACKOFF_CAP", "999ms"}, nil, "AWS_BACKOFF_CAP", ErrRange},
		{"liveness small", []string{"LIVENESS_WINDOW", "59s"}, nil, "LIVENESS_WINDOW", ErrRange},
		{"liveness vs backoff", []string{"LIVENESS_WINDOW", "80s", "AWS_BACKOFF_CAP", "1m"}, nil, "LIVENESS_WINDOW", ErrLiveness},
		{"shutdown zero", []string{"SHUTDOWN_TIMEOUT", "0s"}, nil, "SHUTDOWN_TIMEOUT", ErrRange},
		{"post dot small", []string{"POST_DOT_TIMEOUT", "1s"}, nil, "POST_DOT_TIMEOUT", ErrRange},
		{"lmtp post dot vs budget", []string{"LMTP_POST_DOT_TIMEOUT", "11s"}, nil, "LMTP_POST_DOT_TIMEOUT", ErrHalfPostDot},
		{"server name space", []string{"LMTP_TLS_SERVER_NAME", "mx.example.com "}, nil, "LMTP_TLS_SERVER_NAME", ErrServerName},
		{"server name label", []string{"LMTP_TLS_SERVER_NAME", "-" + secret + ".example.com"}, nil, "LMTP_TLS_SERVER_NAME", ErrServerName},
		{"server name long label", []string{"LMTP_TLS_SERVER_NAME", strings.Repeat("a", 64) + ".example.com"}, nil, "LMTP_TLS_SERVER_NAME", ErrServerName},
		{"server name empty label", []string{"LMTP_TLS_SERVER_NAME", "mx..example.com"}, nil, "LMTP_TLS_SERVER_NAME", ErrServerName},
		{"server name too long", []string{"LMTP_TLS_SERVER_NAME", strings.Repeat("a.", 127)}, nil, "LMTP_TLS_SERVER_NAME", ErrServerName},
		{"server name underscore", []string{"LMTP_TLS_SERVER_NAME", "mx_1.example.com"}, nil, "LMTP_TLS_SERVER_NAME", ErrServerName},
		{"completion", []string{"COMPLETION_POLICY", secret}, nil, "COMPLETION_POLICY", ErrChoice},
		{"virus", []string{"VIRUS_VERDICT_POLICY", "DLQ"}, nil, "VIRUS_VERDICT_POLICY", ErrChoice},
		{"spam drop", []string{"SPAM_VERDICT_POLICY", "drop"}, nil, "SPAM_VERDICT_POLICY", ErrChoice},
		{"trace", []string{"TRACE_HEADER", "1"}, nil, "TRACE_HEADER", ErrBool},
		{"unknown policy", []string{"UNKNOWN_RECIPIENT_POLICY", secret}, nil, "UNKNOWN_RECIPIENT_POLICY", ErrChoice},
		{"delimiter", []string{"SUBADDRESS_DELIMITER", "."}, nil, "SUBADDRESS_DELIMITER", mailbox.ErrDelimiter},
		{"preserve", []string{"PRESERVE_DETAIL", "yes"}, nil, "PRESERVE_DETAIL", ErrBool},
		{"case", []string{"LOCAL_PART_CASE_SENSITIVE", "TRUE"}, nil, "LOCAL_PART_CASE_SENSITIVE", ErrBool},
		{"dedupe", []string{"DEDUPE", "off"}, nil, "DEDUPE", ErrBool},
		{"lmtp no port", []string{"LMTP_ADDR", secret}, nil, "LMTP_ADDR", ErrAddr},
		{"lmtp no host", []string{"LMTP_ADDR", ":24"}, nil, "LMTP_ADDR", ErrAddr},
		{"lmtp port name", []string{"LMTP_ADDR", "mx:lmtp"}, nil, "LMTP_ADDR", ErrAddr},
		{"lmtp port zero", []string{"LMTP_ADDR", "mx:0"}, nil, "LMTP_ADDR", ErrAddr},
		{"lmtp port big", []string{"LMTP_ADDR", "mx:65536"}, nil, "LMTP_ADDR", ErrAddr},
		{"lmtp port padded", []string{"LMTP_ADDR", "mx:024"}, nil, "LMTP_ADDR", ErrAddr},
		{"lmtp host slash", []string{"LMTP_ADDR", "a/b:24"}, nil, "LMTP_ADDR", ErrAddr},
		{"tls mode", []string{"LMTP_TLS_MODE", "none"}, nil, "LMTP_TLS_MODE", ErrChoice},
		{"ca missing", []string{"LMTP_TLS_CA_FILE", "/" + secret}, nil, "LMTP_TLS_CA_FILE", fs.ErrNotExist},
		{"ca empty", []string{"LMTP_TLS_CA_FILE", "/ca"}, map[string][]byte{"/ca": []byte(secret)}, "LMTP_TLS_CA_FILE", ErrNoCerts},
		{"ca big", []string{"LMTP_TLS_CA_FILE", "/ca"}, map[string][]byte{"/ca": append(ca, make([]byte, maxFileSize)...)}, "LMTP_TLS_CA_FILE", ErrFileSize},
		{"groups classical", []string{"LMTP_TLS_GROUPS", "X25519"}, nil, "LMTP_TLS_GROUPS", ErrGroup},
		{"groups repeat", []string{"LMTP_TLS_GROUPS", "X25519MLKEM768,X25519MLKEM768"}, nil, "LMTP_TLS_GROUPS", ErrGroup},
		{"groups empty item", []string{"LMTP_TLS_GROUPS", "X25519MLKEM768,"}, nil, "LMTP_TLS_GROUPS", ErrGroup},
		{"cert only", []string{"LMTP_TLS_CERT_FILE", "/c"}, nil, "LMTP_TLS_CERT_FILE", ErrPair},
		{"key only", []string{"LMTP_TLS_KEY_FILE", "/k"}, nil, "LMTP_TLS_CERT_FILE", ErrPair},
		{"cert missing", []string{"LMTP_TLS_CERT_FILE", "/c", "LMTP_TLS_KEY_FILE", "/k"}, map[string][]byte{"/k": key}, "LMTP_TLS_CERT_FILE", fs.ErrNotExist},
		{"key missing", []string{"LMTP_TLS_CERT_FILE", "/c", "LMTP_TLS_KEY_FILE", "/k"}, map[string][]byte{"/c": cert}, "LMTP_TLS_KEY_FILE", fs.ErrNotExist},
		{"pair mismatch", []string{"LMTP_TLS_CERT_FILE", "/c", "LMTP_TLS_KEY_FILE", "/k"}, map[string][]byte{"/c": otherCert, "/k": key}, "LMTP_TLS_CERT_FILE", ErrKeyPair},
		{"helo", []string{"LMTP_HELO_NAME", secret + "_x"}, nil, "LMTP_HELO_NAME", ErrLMTPConfig},
		{"lmtp timeout", []string{"LMTP_CONNECT_TIMEOUT", "0s"}, nil, "LMTP_CONNECT_TIMEOUT", ErrRange},
		{"lmtp rate", []string{"LMTP_MIN_DATA_RATE", "0"}, nil, "LMTP_MIN_DATA_RATE", ErrRange},
		{"quota", []string{"QUOTA_POLICY", "perm"}, nil, "QUOTA_POLICY", ErrChoice},
		{"metrics", []string{"METRICS_ADDR", secret}, nil, "METRICS_ADDR", ErrAddr},
		{"pprof public", []string{"DEBUG_PPROF", "0.0.0.0:6060"}, nil, "DEBUG_PPROF", ErrLoopback},
		{"pprof name", []string{"DEBUG_PPROF", "localhost:6060"}, nil, "DEBUG_PPROF", ErrLoopback},
		{"pprof no port", []string{"DEBUG_PPROF", "127.0.0.1"}, nil, "DEBUG_PPROF", ErrLoopback},
		{"log level", []string{"LOG_LEVEL", "trace"}, nil, "LOG_LEVEL", ErrChoice},
		{"map missing", []string{"CONFIG_FILE", "/" + secret}, nil, "CONFIG_FILE", fs.ErrNotExist},
		{"map big", nil, map[string][]byte{"/etc/bridge/map.yaml": make([]byte, maxFileSize+1)}, "CONFIG_FILE", ErrFileSize},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(tc.env...)
			f.files["/tls/ca.pem"] = ca
			maps.Copy(f.files, tc.files)
			_, err := Load(f.source())
			checkOnlyError(t, err, tc.setting, tc.want)
		})
	}
}

// checkOnlyError checks that err is exactly one SettingError, for setting and wrapping want, that doesn't
// quote the secret. One bad setting is one error: a check that runs on a value already reported as invalid
// (or missing) would report it again, or report a different setting.
func checkOnlyError(t *testing.T, err error, setting string, want error) {
	t.Helper()
	if err == nil {
		t.Fatal("Load succeeded")
	}
	errs := unjoin(err)
	se, ok := errors.AsType[*SettingError](errs[0])
	if len(errs) != 1 || !ok || se.Name != setting || !errors.Is(se, want) {
		t.Errorf("want only %s: %v; got %v", setting, want, err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error quotes the value: %v", err)
	}
}

func unjoin(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return j.Unwrap()
	}
	return []error{err}
}

func TestRedacted(t *testing.T) {
	t.Parallel()
	ca, cert, key := testPEM(t)
	f := newFake("LMTP_TLS_CERT_FILE", "/c", "LMTP_TLS_KEY_FILE", "/k", "LMTP_TLS_CA_FILE", "/ca")
	f.files["/c"], f.files["/k"], f.files["/ca"] = cert, key, ca
	c := f.load(t)
	type wrapper struct{ C *Config }
	j, err := json.Marshal(wrapper{c})
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{
		fmt.Sprint(c), fmt.Sprintf("%+v|%#v|%s|%q|%x", c, c, c, c, c), fmt.Sprintf("%+v %#v", wrapper{c}, wrapper{c}),
		fmt.Sprint(c.LogValue()), string(j),
	} {
		if strings.Contains(out, "123456789012") || strings.Contains(out, "dovecot") || strings.Contains(out, "PRIVATE") {
			t.Errorf("config leaked: %s", out)
		}
		if !strings.Contains(out, redacted) && !strings.Contains(out, "[") {
			t.Errorf("no placeholder: %s", out)
		}
	}
	if c.String() != redacted || c.GoString() != redacted {
		t.Error("String or GoString not redacted")
	}
	if b, err := c.MarshalText(); err != nil || string(b) != redacted {
		t.Errorf("MarshalText = %q, %v", b, err)
	}
}

func TestSubaddressingOff(t *testing.T) {
	t.Parallel()
	f := newFake("SUBADDRESS_DELIMITER", "none")
	f.files["/etc/bridge/map.yaml"] = []byte("mailboxes:\n  c++@example.com: c++@example.com\n")
	if c := f.load(t); c.Mailbox.Key.Delimiters != "" {
		t.Errorf("delimiters %q, want none", c.Mailbox.Key.Delimiters)
	}
	// With the default delimiter the same source has a detail, so no recipient could match it.
	f.env["SUBADDRESS_DELIMITER"] = ""
	if _, err := Load(f.source()); !errors.Is(err, mailbox.ErrSourceDetail) {
		t.Errorf("got %v, want %v", err, mailbox.ErrSourceDetail)
	}
}

// A bad delimiter is reported even when the map can't be read, so one run shows both.
func TestDelimiterReportedWithoutMap(t *testing.T) {
	t.Parallel()
	_, err := Load(newFake("SUBADDRESS_DELIMITER", ".", "CONFIG_FILE", "/missing").source())
	if n := len(unjoin(err)); n != 2 || !errors.Is(err, mailbox.ErrDelimiter) || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got %v", err)
	}
}

func TestServerNameIP(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"192.0.2.1", "2001:db8::1", "MX-1.Example.com"} {
		if c := newFake("LMTP_TLS_SERVER_NAME", v).load(t); c.LMTP.ServerName != v {
			t.Errorf("%s: got %q", v, c.LMTP.ServerName)
		}
	}
}

func TestQueueRegionWithPort(t *testing.T) {
	t.Parallel()
	const h = "https://SQS.eu-west-1.amazonaws.com:443/123456789012/"
	if c := newFake("SQS_QUEUE_URL", h+"mail", "DLQ_URL", h+"dlq").load(t); c.Region != "eu-west-1" {
		t.Errorf("region %q", c.Region)
	}
}

// case 51: a VPC endpoint queue with a DLQ on the public host takes the public host's region.
func TestQueueRegionOneNamed(t *testing.T) {
	t.Parallel()
	c := newFake("SQS_QUEUE_URL", "https://vpce-1.sqs.eu-west-1.vpce.amazonaws.com/123456789012/mail").load(t)
	if c.Region != "eu-west-1" {
		t.Errorf("region %q", c.Region)
	}
}

func TestParseMapPanic(t *testing.T) {
	t.Parallel()
	_, err := parseMapWith([]byte("mailboxes: {}\n"), func([]byte) (*mapFile, error) { panic(secret) })
	if me, ok := errors.AsType[*MapError](err); !ok || !errors.Is(err, ErrSyntax) || me.Line != 0 {
		t.Errorf("got %v", err)
	}
}

func TestAllErrorsReported(t *testing.T) {
	t.Parallel()
	_, err := Load(newFake("CONCURRENCY", "0", "LOG_LEVEL", "x", "LMTP_ADDR", "").source())
	if n := len(unjoin(err)); n != 3 {
		t.Errorf("got %d errors, want 3: %v", n, err)
	}
}

// case 51: the region comes from the queue host, or from AWS_REGION when the host names none.
func TestQueueRegions(t *testing.T) {
	t.Parallel()
	tests := []struct{ queue, dlq, region, want string }{
		{"https://sqs.cn-north-1.amazonaws.com.cn/123456789012/q", "https://sqs.cn-north-1.amazonaws.com.cn/123456789012/d", "", "cn-north-1"},
		{"https://eu-west-1.queue.amazonaws.com/123456789012/q", "https://sqs.eu-west-1.amazonaws.com/123456789012/d", "", "eu-west-1"},
		{"https://sqs.us-gov-west-1.amazonaws.com/123456789012/q", "https://sqs.us-gov-west-1.amazonaws.com/123456789012/d", "us-gov-west-1", "us-gov-west-1"},
		// A VPC endpoint or an emulator names no region; AWS_REGION does.
		{"https://vpce-1a2b.sqs.eu-west-1.vpce.amazonaws.com/123456789012/q", "https://vpce-1a2b.sqs.eu-west-1.vpce.amazonaws.com/123456789012/d", "eu-west-1", "eu-west-1"},
		{"https://localhost:4566/123456789012/q", "https://localhost:4566/123456789012/d", "us-east-1", "us-east-1"},
		{"https://sqs.notaregion.amazonaws.com/123456789012/q", "https://sqs.notaregion.amazonaws.com/123456789012/d", "eu-north-1", "eu-north-1"},
	}
	for _, tc := range tests {
		c := newFake("SQS_QUEUE_URL", tc.queue, "DLQ_URL", tc.dlq, "AWS_REGION", tc.region).load(t)
		if c.Region != tc.want {
			t.Errorf("%s: region %q, want %q", tc.queue, c.Region, tc.want)
		}
	}
}

func TestMapFile(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		file string
		line int
		want error
	}{
		{"syntax", "mailboxes:\n  a: [\n", 2, ErrSyntax},
		{"syntax at end, no break", "mailboxes:\n  a: [", 2, ErrSyntax},
		{"empty document", "---\n", 1, ErrShape},
		{"explicit map tag on root", "!!map\nmailboxes:\n  a@example.com: a@example.com\n", 1, ErrShape},
		{"explicit map tag on section", "mailboxes: !!map\n  " + secret + "@example.com: a@example.com\n", 1, ErrSection},
		{"explicit null tag on section", "mailboxes: !!null\ndomains:\n  example.net: a@example.com\n", 1, ErrSection},
		{"tab", "mailboxes:\n\t\"" + secret + "@example.com\": x\n", 2, ErrSyntax},
		{"duplicate key", "mailboxes:\n  \"" + secret + "@example.com\": a@example.com\n  \"" + secret + "@example.com\": b@example.com\n", 3, mailbox.ErrDuplicate},
		{"two documents", "mailboxes: {}\n---\ndomains: {}\n", 0, ErrSyntax},
		{"empty", "", 0, ErrSyntax},
		{"list", "- " + secret + "\n", 1, ErrShape},
		{"unknown key", "mailboxes: {}\n" + secret + ": {}\n", 2, ErrShape},
		{"repeated section", "mailboxes: {}\ndomains: {}\nmailboxes: {}\n", 3, ErrShape},
		{"tagged key", "!!str mailboxes: {}\n", 1, ErrShape},
		{"anchored root", "&r\nmailboxes: {}\n", 1, ErrShape},
		{"section list", "mailboxes:\n  - " + secret + "\n", 2, ErrSection},
		{"section scalar", "mailboxes: " + secret + "\n", 1, ErrSection},
		{"anchored section", "mailboxes: &m\n  a@example.com: a@example.com\n", 1, ErrSection},
		{"int target", "mailboxes:\n  \"" + secret + "@example.com\": 12\n", 2, ErrSection},
		{"null target", "mailboxes:\n  \"" + secret + "@example.com\":\n", 2, ErrSection},
		{"tagged target", "mailboxes:\n  \"" + secret + "@example.com\": !!str a@example.com\n", 2, ErrSection},
		{"alias", "mailboxes:\n  a@example.com: &t a@example.com\n  b@example.com: *t\n", 2, ErrSection},
		{"merge", "base: &b\n  a@example.com: a@example.com\nmailboxes:\n  <<: *b\n", 1, ErrShape},
		{"bad source", "mailboxes:\n  a@example.com: a@example.com\n  \"" + secret + "\": a@example.com\n", 3, nil},
		{"bad target", "domains:\n  example.net: \"" + secret + "\"\n", 2, nil},
		{"duplicate entry", "mailboxes:\n  " + secret + "@example.com: a@example.com\n  " + strings.ToUpper(secret) + "@EXAMPLE.com: b@example.com\n", 3, mailbox.ErrDuplicate},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake()
			f.files["/etc/bridge/map.yaml"] = []byte(tc.file)
			_, err := Load(f.source())
			if err == nil {
				t.Fatal("Load succeeded")
			}
			if strings.Contains(strings.ToLower(err.Error()), secret) {
				t.Errorf("error quotes the file: %v", err)
			}
			me, ok := errors.AsType[*MapError](err)
			if !ok {
				t.Fatalf("got %v, want a MapError", err)
			}
			if me.Line != tc.line || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("got %v (line %d), want line %d: %v", err, me.Line, tc.line, tc.want)
			}
		})
	}
}

func TestEmptyMap(t *testing.T) {
	t.Parallel()
	f := newFake()
	f.files["/etc/bridge/map.yaml"] = []byte("mailboxes:\ndomains: {}\n")
	_, err := Load(f.source())
	if se, ok := errors.AsType[*SettingError](err); !ok || se.Name != "CONFIG_FILE" || !errors.Is(err, mailbox.ErrEmpty) {
		t.Errorf("got %v, want CONFIG_FILE: %v", err, mailbox.ErrEmpty)
	}
}

func TestMapErrorText(t *testing.T) {
	t.Parallel()
	f := newFake()
	f.files["/etc/bridge/map.yaml"] = []byte("mailboxes:\n  a@example.com: a@example.com\n\n  A@example.COM: b@example.com\n")
	_, err := Load(f.source())
	const want = "config: CONFIG_FILE line 4: mailboxes entry source: duplicates the entry on line 2"
	if err == nil || err.Error() != want {
		t.Errorf("got %v, want %q", err, want)
	}
	if !errors.Is(err, mailbox.ErrDuplicate) {
		t.Error("doesn't wrap ErrDuplicate")
	}
	if got := (&MapError{Err: ErrSyntax}).Error(); got != "config: CONFIG_FILE: is not valid YAML" {
		t.Errorf("no-line text %q", got)
	}
}

// TestEntryErrorOutOfRange covers indices the mailbox package never reports, so a mismatch can't panic.
func TestEntryErrorOutOfRange(t *testing.T) {
	t.Parallel()
	m := &mapFile{lines: map[string][]int{"mailboxes": {7}}}
	err := m.entryError(&mailbox.EntryError{Section: "mailboxes", Index: 3, Field: "source", Other: 9, Err: mailbox.ErrDuplicate})
	me, ok := errors.AsType[*MapError](err)
	if !ok || me.Line != 0 || !errors.Is(err, mailbox.ErrDuplicate) {
		t.Errorf("got %v", err)
	}
}

func TestSettingsTable(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, s := range Settings() {
		if seen[s.Name] || s.Doc == "" || !strings.HasSuffix(s.Doc, ".") {
			t.Errorf("%s: duplicate, or doc missing or not a sentence", s.Name)
		}
		seen[s.Name] = true
	}
	// Every default must load: TestDefaults covers that by setting only the required ones.
	for _, s := range settings {
		if s.required && s.def != "" {
			t.Errorf("%s is required but has a default", s.name)
		}
	}
}

func TestReadFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "cfg", "..data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cfg", "..data", "map.yaml"), []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "outside"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A ConfigMap-style link within the directory works; one out of it doesn't.
	if err := os.Symlink(filepath.Join("..data", "map.yaml"), filepath.Join(dir, "cfg", "map.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "outside"), filepath.Join(dir, "cfg", "escape")); err != nil {
		t.Fatal(err)
	}
	b, err := OS().ReadFile(filepath.Join(dir, "cfg", "map.yaml"), 4)
	if err != nil || string(b) != "01234" {
		t.Errorf("limited read: %q, %v", b, err)
	}
	if _, err := OS().ReadFile(filepath.Join(dir, "cfg", "escape"), 4); err == nil {
		t.Error("followed a link out of the directory")
	}
	if _, err := OS().ReadFile(filepath.Join(dir, "missing", "x"), 4); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing directory: %v", err)
	}
	if _, err := OS().ReadFile(filepath.Join(dir, "cfg", "nope"), 4); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	if _, ok := OS().LookupEnv("SES_LMTP_BRIDGE_TEST_UNSET_" + secret); ok {
		t.Error("LookupEnv found an unset variable")
	}
}

// TestReadErrorKeepsOnlySystemError checks that a non-path error passes through unchanged.
func TestReadErrorKeepsOnlySystemError(t *testing.T) {
	t.Parallel()
	errOdd := errors.New("odd")
	l := &loader{src: Source{ReadFile: func(string, int64) ([]byte, error) { return nil, errOdd }}}
	if _, err := l.read("/x"); !errors.Is(err, errOdd) {
		t.Errorf("got %v", err)
	}
}

// testPEM returns a CA certificate, and a leaf certificate and key it signed, as PEM.
func testPEM(t *testing.T) (ca, cert, key []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "bridge.example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// TestRangeBoundaries pins each documented limit (design §4) from both sides: the bound loads, and one step
// past it is ErrRange. The extra settings keep the cross-checks out of the way.
func TestRangeBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		setting, ok, bad string
		extra            []string
	}{
		{"S3_LIFECYCLE_DAYS", "1", "0", nil},
		{"S3_LIFECYCLE_DAYS", "36500", "36501", nil},
		{"CONCURRENCY", "1", "0", nil},
		{"CONCURRENCY", "100", "101", nil},
		{"MAX_MESSAGES", "1", "0", nil}, // 0 isn't "unset": only the empty string is
		{"MAX_MESSAGES", "10", "11", nil},
		{"MAX_MESSAGE_BYTES", "1", "0", nil},
		{"LRU_SIZE", "100", "99", nil},
		{"BACKOFF_CAP", "1s", "999ms", nil},
		{"BACKOFF_CAP", "12h", "12h0m1s", nil},
		{"AWS_BACKOFF_CAP", "1s", "999ms", nil},
		{"AWS_BACKOFF_CAP", "15m", "15m1s", []string{"LIVENESS_WINDOW", "1h"}},
		{"LIVENESS_WINDOW", "1m", "59s", []string{"AWS_BACKOFF_CAP", "39s"}},
		{"SHUTDOWN_TIMEOUT", "1s", "999ms", nil},
		{"POST_DOT_TIMEOUT", "2s", "1999ms", []string{"LMTP_POST_DOT_TIMEOUT", "1s"}},
		{"LMTP_CONNECT_TIMEOUT", "1s", "999ms", nil},
		{"LMTP_COMMAND_TIMEOUT", "1s", "999ms", nil},
		{"LMTP_DATA_TIMEOUT", "1s", "999ms", nil},
		{"LMTP_POST_DOT_TIMEOUT", "1s", "999ms", nil},
		{"LMTP_MIN_DATA_RATE", "1", "0", nil},
	}
	for _, tc := range tests {
		ok := newFake(append(slices.Clone(tc.extra), tc.setting, tc.ok)...)
		if _, err := Load(ok.source()); err != nil {
			t.Errorf("%s=%s: %v", tc.setting, tc.ok, err)
		}
		_, err := Load(newFake(append(slices.Clone(tc.extra), tc.setting, tc.bad)...).source())
		if se, isSE := errors.AsType[*SettingError](err); !isSE || se.Name != tc.setting || !errors.Is(err, ErrRange) || len(unjoin(err)) != 1 {
			t.Errorf("%s=%s: got %v, want only %s: %v", tc.setting, tc.bad, err, tc.setting, ErrRange)
		}
	}
}

// TestChoices checks that every allowed value of every enumerated setting maps to its own constant, not
// just the default and one alternative.
func TestChoices(t *testing.T) {
	t.Parallel()
	tests := []struct {
		setting, value string
		get            func(*Config) any
		want           any
	}{
		{"COMPLETION_POLICY", "delete", func(c *Config) any { return c.Completion }, Delete},
		{"COMPLETION_POLICY", "retain", func(c *Config) any { return c.Completion }, Retain},
		{"VIRUS_VERDICT_POLICY", "dlq", func(c *Config) any { return c.Virus }, DeadLetter},
		{"VIRUS_VERDICT_POLICY", "deliver", func(c *Config) any { return c.Virus }, Deliver},
		{"VIRUS_VERDICT_POLICY", "drop", func(c *Config) any { return c.Virus }, Drop},
		{"SPAM_VERDICT_POLICY", "deliver", func(c *Config) any { return c.Spam }, Deliver},
		{"SPAM_VERDICT_POLICY", "dlq", func(c *Config) any { return c.Spam }, DeadLetter},
		{"QUOTA_POLICY", "temporary", func(c *Config) any { return c.LMTP.QuotaPermanent }, false},
		{"QUOTA_POLICY", "permanent", func(c *Config) any { return c.LMTP.QuotaPermanent }, true},
		{"LMTP_TLS_MODE", "tls", func(c *Config) any { return c.LMTP.Mode }, lmtp.ImplicitTLS},
		{"LMTP_TLS_MODE", "starttls", func(c *Config) any { return c.LMTP.Mode }, lmtp.StartTLS},
		{"UNKNOWN_RECIPIENT_POLICY", "deliver_known", func(c *Config) any { return c.Mailbox.Unknown }, mailbox.DeliverKnown},
		{"UNKNOWN_RECIPIENT_POLICY", "dlq", func(c *Config) any { return c.Mailbox.Unknown }, mailbox.DLQ},
		{"UNKNOWN_RECIPIENT_POLICY", "drop", func(c *Config) any { return c.Mailbox.Unknown }, mailbox.Drop},
		{"LOG_LEVEL", "debug", func(c *Config) any { return c.LogLevel }, LevelDebug},
		{"LOG_LEVEL", "info", func(c *Config) any { return c.LogLevel }, LevelInfo},
		{"LOG_LEVEL", "warn", func(c *Config) any { return c.LogLevel }, LevelWarn},
		{"LOG_LEVEL", "error", func(c *Config) any { return c.LogLevel }, LevelError},
	}
	for _, tc := range tests {
		c := newFake(tc.setting, tc.value).load(t)
		if got := tc.get(c); got != tc.want {
			t.Errorf("%s=%s: got %v, want %v", tc.setting, tc.value, got, tc.want)
		}
	}
	// The values are distinct, so no two choices of one setting can collapse onto one constant unnoticed.
	if len(map[any]bool{LevelDebug: true, LevelInfo: true, LevelWarn: true, LevelError: true}) != 4 ||
		len(map[any]bool{Deliver: true, DeadLetter: true, Drop: true}) != 3 || Delete == Retain {
		t.Error("enumeration constants collide")
	}
}

// TestQueueURLShape covers the edges of the queue URL form (design §4) that the error table doesn't.
func TestQueueURLShape(t *testing.T) {
	t.Parallel()
	const host = "https://sqs.eu-west-1.amazonaws.com/"
	region32 := "eu-" + strings.Repeat("w", 27) + "-1"
	for _, u := range []string{
		host + "123456789012/" + strings.Repeat("a", 80),
		host + "123456789012/my_queue-1",
		"https://sqs." + region32 + ".amazonaws.com/123456789012/q",
	} {
		dlq := strings.TrimSuffix(u, u[strings.LastIndex(u, "/")+1:]) + "dlq"
		if _, err := Load(newFake("SQS_QUEUE_URL", u, "DLQ_URL", dlq, "AWS_REGION", "").source()); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	if c := newFake("SQS_QUEUE_URL", "https://sqs."+region32+".amazonaws.com/123456789012/q",
		"DLQ_URL", "https://sqs."+region32+".amazonaws.com/123456789012/d").load(t); c.Region != region32 {
		t.Errorf("32-character region not derived: %q", c.Region)
	}
	for _, u := range []string{
		host + "1234567890123/q",       // 13-digit account
		host + "123456789012/m%61il",   // an escape can spell another name for the same queue
		host + "123456789012/q.x",      // only .fifo is documented, but no dot is a standard name
		host + "123456789012/q%2Dfifo", // escaped hyphen
	} {
		_, err := Load(newFake("SQS_QUEUE_URL", u).source())
		if se, ok := errors.AsType[*SettingError](err); !ok || se.Name != "SQS_QUEUE_URL" || !errors.Is(err, ErrQueueURL) {
			t.Errorf("%s: got %v, want %v", u, err, ErrQueueURL)
		}
	}
	for _, r := range []string{"eu-1", "eu-" + strings.Repeat("w", 28) + "-1"} { // two words; 33 characters
		_, err := Load(newFake("AWS_REGION", r).source())
		if se, ok := errors.AsType[*SettingError](err); !ok || se.Name != "AWS_REGION" || !errors.Is(err, ErrRegion) {
			t.Errorf("AWS_REGION=%s: got %v, want %v", r, err, ErrRegion)
		}
		// A host naming such a region names none, so AWS_REGION is needed.
		q := "https://sqs." + r + ".amazonaws.com/123456789012/"
		_, err = Load(newFake("SQS_QUEUE_URL", q+"q", "DLQ_URL", q+"d").source())
		if se, ok := errors.AsType[*SettingError](err); !ok || se.Name != "AWS_REGION" || !errors.Is(err, ErrRequired) {
			t.Errorf("host region %s: got %v, want AWS_REGION: %v", r, err, ErrRequired)
		}
	}
}

// TestAddrShape covers the port and host edges of LMTP_ADDR and METRICS_ADDR.
func TestAddrShape(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"mx:1", "mx:65535", "[2001:db8::1]:24", "192.0.2.1:24"} {
		if c := newFake("LMTP_ADDR", a).load(t); c.LMTP.Addr != a {
			t.Errorf("LMTP_ADDR %s: got %q", a, c.LMTP.Addr)
		}
	}
	for _, a := range []string{"m x:24", "mx: 24", "mx:+24", "mx:-1"} {
		_, err := Load(newFake("LMTP_ADDR", a).source())
		if se, ok := errors.AsType[*SettingError](err); !ok || se.Name != "LMTP_ADDR" || !errors.Is(err, ErrAddr) {
			t.Errorf("LMTP_ADDR %q: got %v, want %v", a, err, ErrAddr)
		}
	}
	if c := newFake("METRICS_ADDR", ":1").load(t); c.MetricsAddr != ":1" {
		t.Errorf("METRICS_ADDR :1: got %q", c.MetricsAddr)
	}
	if c := newFake("DEBUG_PPROF", "127.0.0.2:6060").load(t); c.PprofAddr != "127.0.0.2:6060" {
		t.Errorf("DEBUG_PPROF: got %q", c.PprofAddr)
	}
}

// TestMapFileStrict covers YAML features design §4 forbids that TestMapFile's cases don't reach, and line
// citation when an entry spans lines.
func TestMapFileStrict(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		file string
		line int
		want error
	}{
		{"custom tag root", "!" + secret + "\nmailboxes:\n  a@example.com: a@example.com\n", 1, ErrShape},
		{"custom tag section", "mailboxes: !" + secret + "\n  a@example.com: a@example.com\n", 1, ErrSection},
		{"anchored empty section", "mailboxes: &m\ndomains:\n  example.net: a@example.com\n", 1, ErrSection},
		{"int source", "mailboxes:\n  12: a@example.com\n", 2, ErrSection},
		{"bool source", "mailboxes:\n  true: a@example.com\n", 2, ErrSection},
		{"tagged source", "mailboxes:\n  !!str a@example.com: a@example.com\n", 2, ErrSection},
		{"anchored source", "mailboxes:\n  &s a@example.com: a@example.com\n", 2, ErrSection},
		// A merge key needs no alias: an inline mapping merges too.
		{"inline merge", "mailboxes:\n  <<: {a@example.com: a@example.com}\n", 2, ErrSection},
		{"aliased section", "mailboxes: &m\n  a@example.com: a@example.com\ndomains: *m\n", 1, ErrSection},
		// The error cites the entry's key, not its value on a later line.
		{"value on next line", "mailboxes:\n  \"" + secret + "\":\n    a@example.com\n", 2, nil},
		{"complex key", "mailboxes:\n  ? \"" + secret + "\"\n  : a@example.com\n", 2, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake()
			f.files["/etc/bridge/map.yaml"] = []byte(tc.file)
			_, err := Load(f.source())
			if err == nil {
				t.Fatal("Load succeeded")
			}
			if strings.Contains(strings.ToLower(err.Error()), secret) {
				t.Errorf("error quotes the file: %v", err)
			}
			me, ok := errors.AsType[*MapError](err)
			if !ok || len(unjoin(err)) != 1 {
				t.Fatalf("got %v, want one MapError", err)
			}
			if me.Line != tc.line || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("got %v (line %d), want line %d: %v", err, me.Line, tc.line, tc.want)
			}
		})
	}
}

// TestMapFileSizeLimit checks that a map of exactly 1 MiB loads: the limit is "at most", not "under".
func TestMapFileSizeLimit(t *testing.T) {
	t.Parallel()
	pad := maxFileSize - len(testMap) - len("#\n")
	b := []byte(testMap + "#" + strings.Repeat("x", pad) + "\n")
	if len(b) != maxFileSize {
		t.Fatalf("fixture is %d bytes", len(b))
	}
	f := newFake()
	f.files["/etc/bridge/map.yaml"] = b
	if c := f.load(t); len(c.Mailbox.Mailboxes) != 2 {
		t.Errorf("got %d mailboxes", len(c.Mailbox.Mailboxes))
	}
}

// TestEntryErrorBounds covers the exact edges of the line lookup, so an index one past the end can't panic.
func TestEntryErrorBounds(t *testing.T) {
	t.Parallel()
	m := &mapFile{lines: map[string][]int{"mailboxes": {7, 9}}}
	for _, tc := range []struct{ index, other, line int }{{2, 0, 0}, {-1, 0, 0}, {1, 2, 9}, {1, -1, 9}, {1, 0, 9}} {
		err := m.entryError(&mailbox.EntryError{Section: "mailboxes", Index: tc.index, Field: "source", Other: tc.other, Err: mailbox.ErrDuplicate})
		me, ok := errors.AsType[*MapError](err)
		if !ok || me.Line != tc.line || !errors.Is(err, mailbox.ErrDuplicate) {
			t.Errorf("index %d other %d: got %v", tc.index, tc.other, err)
		}
		_, cites := errors.AsType[*duplicateError](err)
		if wantCite := tc.other == 0; cites != wantCite {
			t.Errorf("index %d other %d: cites another line = %v", tc.index, tc.other, cites)
		}
	}
}

// TestPprofPort checks that DEBUG_PPROF needs a valid port as well as a loopback host.
func TestPprofPort(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:x", "[::1]:06060"} {
		_, err := Load(newFake("DEBUG_PPROF", a).source())
		if se, ok := errors.AsType[*SettingError](err); !ok || se.Name != "DEBUG_PPROF" || !errors.Is(err, ErrLoopback) {
			t.Errorf("DEBUG_PPROF %q: got %v, want %v", a, err, ErrLoopback)
		}
	}
}

// TestSettingErrorText checks that the text names the setting (design §4: "by name").
func TestSettingErrorText(t *testing.T) {
	t.Parallel()
	_, err := Load(newFake("CONCURRENCY", "0", "SNS_TOPIC_ARN", secret).source())
	const want = "config: SNS_TOPIC_ARN is not a valid SNS topic ARN\nconfig: CONCURRENCY is out of range"
	if err == nil || err.Error() != want {
		t.Errorf("got %q, want %q", err, want)
	}
}

// TestSettingsDefaults checks what --help prints against the defaults design §4 documents, an oracle
// independent of the table that Load reads.
func TestSettingsDefaults(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"CONCURRENCY": "1", "MAX_MESSAGE_BYTES": strconv.Itoa(48 << 20), "LRU_SIZE": "10000",
		"BACKOFF_CAP": "15m", "AWS_BACKOFF_CAP": "1m", "LIVENESS_WINDOW": "10m", "SHUTDOWN_TIMEOUT": "25s",
		"POST_DOT_TIMEOUT": "20s", "COMPLETION_POLICY": "delete", "UNKNOWN_RECIPIENT_POLICY": "deliver_known",
		"VIRUS_VERDICT_POLICY": "dlq", "SPAM_VERDICT_POLICY": "deliver", "QUOTA_POLICY": "temporary",
		"TRACE_HEADER": "false", "SUBADDRESS_DELIMITER": "+", "PRESERVE_DETAIL": "true",
		"LOCAL_PART_CASE_SENSITIVE": "false", "DEDUPE": "true", "LMTP_TLS_MODE": "tls",
		"LMTP_TLS_GROUPS": "X25519MLKEM768", "LMTP_HELO_NAME": "localhost", "LMTP_CONNECT_TIMEOUT": "10s",
		"LMTP_COMMAND_TIMEOUT": "30s", "LMTP_DATA_TIMEOUT": "60s", "LMTP_MIN_DATA_RATE": "65536",
		"LMTP_POST_DOT_TIMEOUT": "10s", "METRICS_ADDR": ":9090", "LOG_LEVEL": "info",
		// No default: required, derived from another setting, or off when unset.
		"SQS_QUEUE_URL": "", "DLQ_URL": "", "AWS_REGION": "", "S3_LIFECYCLE_DAYS": "", "S3_BUCKET": "",
		"S3_KEY_PREFIX": "", "SNS_TOPIC_ARN": "", "MAX_MESSAGES": "", "CONFIG_FILE": "", "LMTP_ADDR": "",
		"LMTP_TLS_CA_FILE": "", "LMTP_TLS_SERVER_NAME": "", "LMTP_TLS_CERT_FILE": "", "LMTP_TLS_KEY_FILE": "",
		"DEBUG_PPROF": "",
	}
	got := map[string]string{}
	for _, s := range Settings() {
		got[s.Name] = s.Default
	}
	if !maps.Equal(got, want) {
		t.Errorf("Settings defaults:\n got %v\nwant %v", got, want)
	}
}
