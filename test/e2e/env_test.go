// SPDX-License-Identifier: MIT

//go:build e2e

// Package e2e runs the built image against the AWS Emulator and Dovecot (design §10). The image comes from
// SESLMTP_E2E_IMAGE; `make e2e` builds it with ko and sets it.
package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/container"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/dovecot"
	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/emulator"
)

// imageEnv names the image under test.
const imageEnv = "SESLMTP_E2E_IMAGE"

// The queues give a retry horizon of a few seconds, and retention and lifecycle values that pass the
// start-up checks without a warning (design §3.10).
const (
	bucket          = "e2e-inbound"
	keyPrefix       = "inbound/"
	visibility      = 10 // seconds
	maxReceiveCount = 3
	retention       = 14 * 24 * 60 * 60 // seconds, the SQS maximum
	lifecycleDays   = 31
	backoffCap      = "1s"
)

// Paths in the bridge container. Its root is read-only, so they are copied in before it starts.
const (
	mapPath   = "/etc/seslmtp/mailboxes.yaml"
	awsCAPath = "/etc/seslmtp/aws-ca.pem"
	lmtpCA    = "/etc/seslmtp/lmtp-ca.pem"
)

// mailboxes is the map: alice, carol and full (whose mailbox is over quota) are known, anyone else is
// unknown (deliver_known). zq7ghost is mapped but has no Dovecot account, so Dovecot rejects it at RCPT.
const mailboxes = `mailboxes:
  "alice@example.com": "alice@example.com"
  "carol@example.com": "carol@example.com"
  "full@example.com": "full@example.com"
  "zq7ghost@example.com": "zq7ghost@example.com"
`

// env is one test's emulator, Dovecot, AWS resources and bridge.
type env struct {
	t   *testing.T
	em  *emulator.Emulator
	dc  *dovecot.Server
	sqs *sqs.Client
	s3  *s3.Client
	sns *sns.Client

	queueURL, dlqURL, topicARN string
	queueARN, dlqARN           string
	metrics                    string // the bridge's METRICS_ADDR
	bridge                     *container.Container
}

// newEnv starts the emulator and Dovecot with profile p and creates the bucket, the queues and the topic. raw
// selects raw message delivery for the queue's subscription; otherwise SNS wraps each notification in its
// envelope.
func newEnv(t *testing.T, p dovecot.Profile, raw bool) *env {
	t.Helper()
	image := os.Getenv(imageEnv)
	if image == "" {
		t.Fatalf("%s must name the image under test; `make e2e` builds one", imageEnv)
	}
	e := &env{t: t, em: emulator.Start(t), dc: dovecot.Start(t, p)}
	hc := awsclient.HTTPClient(e.em.RootCAs)
	creds := credentials.NewStaticCredentialsProvider(e.em.AccessKeyID, e.em.SecretAccessKey, "")
	e.sqs = sqs.New(sqs.Options{
		Region: e.em.Region, HTTPClient: hc, Credentials: creds, BaseEndpoint: aws.String(e.em.URL),
	})
	e.s3 = s3.New(s3.Options{
		Region: e.em.Region, HTTPClient: hc, Credentials: creds, BaseEndpoint: aws.String(e.em.URL),
		UsePathStyle: true,
	})
	e.sns = sns.New(sns.Options{
		Region: e.em.Region, HTTPClient: hc, Credentials: creds, BaseEndpoint: aws.String(e.em.URL),
	})

	ctx := t.Context()
	if _, err := e.s3.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	e.dlqURL, e.dlqARN = e.createQueue("e2e-dlq", map[string]string{
		"MessageRetentionPeriod": strconv.Itoa(retention),
	})
	e.queueURL, e.queueARN = e.createQueue("e2e-inbound", map[string]string{
		"MessageRetentionPeriod": strconv.Itoa(retention),
		"VisibilityTimeout":      strconv.Itoa(visibility),
		"RedrivePolicy": fmt.Sprintf(`{"deadLetterTargetArn":%q,"maxReceiveCount":"%d"}`,
			e.dlqARN, maxReceiveCount),
	})
	topic, err := e.sns.CreateTopic(ctx, &sns.CreateTopicInput{Name: aws.String("e2e-inbound")})
	if err != nil {
		t.Fatalf("CreateTopic: %v", err)
	}
	e.topicARN = aws.ToString(topic.TopicArn)
	// Only this topic may send to the queue: the control that stands in for SNS signatures (design §2.1).
	policy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow",`+
		`"Principal":{"Service":"sns.amazonaws.com"},"Action":"sqs:SendMessage","Resource":%q,`+
		`"Condition":{"ArnEquals":{"aws:SourceArn":%q}}}]}`, e.queueARN, e.topicARN)
	if _, err := e.sqs.SetQueueAttributes(ctx, &sqs.SetQueueAttributesInput{
		QueueUrl: aws.String(e.queueURL), Attributes: map[string]string{"Policy": policy},
	}); err != nil {
		t.Fatalf("SetQueueAttributes Policy: %v", err)
	}
	attrs := map[string]string{}
	if raw {
		attrs["RawMessageDelivery"] = "true"
	}
	if _, err := e.sns.Subscribe(ctx, &sns.SubscribeInput{
		TopicArn: topic.TopicArn, Protocol: aws.String("sqs"), Endpoint: aws.String(e.queueARN),
		Attributes: attrs, ReturnSubscriptionArn: true,
	}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	e.checkShape(raw)
	return e
}

// checkShape publishes a probe and checks that it reaches the queue in the subscription's shape, so a raw
// test can't silently run the envelope path. It drains confirmations and the probe before the bridge starts.
func (e *env) checkShape(raw bool) {
	e.t.Helper()
	const probe = `{"probe":true}`
	if _, err := e.sns.Publish(e.t.Context(), &sns.PublishInput{
		TopicArn: aws.String(e.topicARN), Message: aws.String(probe),
	}); err != nil {
		e.t.Fatalf("Publish probe: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		got, err := e.sqs.ReceiveMessage(e.t.Context(), &sqs.ReceiveMessageInput{
			QueueUrl: aws.String(e.queueURL), WaitTimeSeconds: 1, MaxNumberOfMessages: 10,
		})
		if err != nil {
			e.t.Fatalf("ReceiveMessage probe: %v", err)
		}
		for _, m := range got.Messages {
			if _, err := e.sqs.DeleteMessage(e.t.Context(), &sqs.DeleteMessageInput{
				QueueUrl: aws.String(e.queueURL), ReceiptHandle: m.ReceiptHandle,
			}); err != nil {
				e.t.Fatalf("DeleteMessage probe: %v", err)
			}
			body := aws.ToString(m.Body)
			var env struct{ Type, Message string }
			isEnvelope := json.Unmarshal([]byte(body), &env) == nil && env.Type == "Notification"
			switch {
			case raw && body == probe, !raw && isEnvelope && env.Message == probe:
				return
			case raw && isEnvelope, !raw && body == probe:
				e.t.Fatalf("the probe arrived in the wrong shape (raw = %v)", raw)
			}
			// Anything else, such as a subscription confirmation, is drained.
		}
	}
	e.t.Fatal("the probe didn't reach the queue")
}

// createQueue creates a queue and returns its URL, as the bridge reaches it through the proxy, and its ARN.
func (e *env) createQueue(name string, attrs map[string]string) (url, arn string) {
	e.t.Helper()
	q, err := e.sqs.CreateQueue(e.t.Context(), &sqs.CreateQueueInput{QueueName: aws.String(name), Attributes: attrs})
	if err != nil {
		e.t.Fatalf("CreateQueue %s: %v", name, err)
	}
	got, err := e.sqs.GetQueueAttributes(e.t.Context(), &sqs.GetQueueAttributesInput{
		QueueUrl: q.QueueUrl, AttributeNames: []sqstypes.QueueAttributeName{sqstypes.QueueAttributeNameQueueArn},
	})
	if err != nil {
		e.t.Fatalf("GetQueueAttributes %s: %v", name, err)
	}
	arn = got.Attributes[string(sqstypes.QueueAttributeNameQueueArn)]
	// arn:aws:sqs:<region>:<account>:<name>
	parts := strings.Split(arn, ":")
	if len(parts) != 6 {
		e.t.Fatalf("queue ARN has %d parts, want 6", len(parts))
	}
	return e.em.URL + "/" + parts[4] + "/" + name, arn
}

// startBridge runs the image with a read-only root and no tmpfs (invariant 7), on the host's network so it
// reaches the emulator's proxy and Dovecot on 127.0.0.1, and waits until /readyz passes. A setting in extra
// overrides a default of the same name: the later value of a repeated name wins.
func (e *env) startBridge(extra ...string) {
	e.t.Helper()
	e.metrics = freeAddr(e.t)
	settings := []string{
		"SQS_QUEUE_URL=" + e.queueURL,
		"DLQ_URL=" + e.dlqURL,
		"AWS_REGION=" + e.em.Region,
		"AWS_ENDPOINT_URL=" + e.em.URL,
		"AWS_ACCESS_KEY_ID=" + e.em.AccessKeyID,
		"AWS_SECRET_ACCESS_KEY=" + e.em.SecretAccessKey,
		"SSL_CERT_FILE=" + awsCAPath,
		"S3_LIFECYCLE_DAYS=" + strconv.Itoa(lifecycleDays),
		"S3_BUCKET=" + bucket,
		"S3_KEY_PREFIX=" + keyPrefix,
		"SNS_TOPIC_ARN=" + e.topicARN,
		"BACKOFF_CAP=" + backoffCap,
		"CONFIG_FILE=" + mapPath,
		"LMTP_ADDR=" + e.dc.Addr,
		"LMTP_TLS_CA_FILE=" + lmtpCA,
		"LMTP_TLS_SERVER_NAME=" + dovecot.ServerName,
		"METRICS_ADDR=" + e.metrics,
		"LOG_LEVEL=debug",
	}
	// --pull never: the image under test is local, so a missing one fails instead of being fetched from
	// whatever answers for a registry named localhost.
	opts := []string{"--network", "host", "--read-only", "--pull", "never"}
	engine, err := container.Engine()
	if err != nil {
		e.t.Fatal(err)
	}
	// Nothing writable at all (invariant 7). Podman otherwise mounts writable tmpfs on /tmp, /var/tmp and
	// /run of a read-only container, and docker one on /dev/shm.
	if engine == "podman" {
		opts = append(opts, "--read-only-tmpfs=false")
	} else {
		opts = append(opts, "--ipc", "none")
	}
	e.bridge = container.Start(e.t, container.Spec{
		Image:   os.Getenv(imageEnv),
		Options: opts,
		Env:     append(settings, extra...),
		Files: []container.File{
			{Path: mapPath, Contents: []byte(mailboxes)},
			{Path: awsCAPath, Contents: e.em.CAPEM},
			{Path: lmtpCA, Contents: e.dc.CAPEM},
		},
	})
	e.bridge.Redact(e.em.SecretAccessKey)
	e.waitFor("/readyz to pass", time.Minute, func() bool {
		code, _, err := e.get("/readyz")
		return err == nil && code == http.StatusOK
	})
	// The metrics port was only free when freeAddr checked it: if another test's bridge took it first, this
	// bridge exited and /readyz answered for the other one.
	if !e.bridge.Running() {
		e.t.Fatalf("bridge exited during start-up\n%s", e.bridge.Logs())
	}
}

// freeAddr returns a 127.0.0.1 address with a port that was free a moment ago.
func freeAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

var client = &http.Client{Timeout: 5 * time.Second}

// get requests path from the bridge's metrics port and returns the status code and body.
func (e *env) get(path string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodGet, "http://"+e.metrics+path, http.NoBody)
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// metric returns the value of one series from /metrics, such as
// `seslmtp_messages_finished_total{outcome="completed"}`, or 0 if it is absent.
func (e *env) metric(series string) float64 {
	e.t.Helper()
	code, body, err := e.get("/metrics")
	if err != nil || code != http.StatusOK {
		e.t.Fatalf("GET /metrics: %d %v", code, err)
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		name, value, ok := strings.Cut(sc.Text(), " ")
		if ok && name == series {
			v, err := strconv.ParseFloat(value, 64)
			if err != nil {
				e.t.Fatalf("metric %s: %v", series, err)
			}
			return v
		}
	}
	return 0
}

// waitFor polls cond until it holds, failing the test with the bridge's logs after timeout.
func (e *env) waitFor(what string, timeout time.Duration, cond func() bool) {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			logs := ""
			if e.bridge != nil {
				logs = e.bridge.Logs()
			}
			e.t.Fatalf("timed out after %v waiting for %s\nbridge logs:\n%s", timeout, what, logs)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// message is one inbound email: its SES message ID names the object.
type message struct {
	id         string
	sender     string
	recipients []string
	body       string
	// tagging, if set, is the object's tag set as a URL query string, as if an earlier notification wrote it.
	tagging string
}

// receive stores m as SES's S3 action would and publishes its Received notification to the topic.
func (e *env) receive(m message) {
	e.t.Helper()
	key := keyPrefix + m.id
	in := &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(key), Body: strings.NewReader(m.body)}
	if m.tagging != "" {
		in.Tagging = aws.String(m.tagging)
	}
	if _, err := e.s3.PutObject(e.t.Context(), in); err != nil {
		e.t.Fatalf("PutObject: %v", err)
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	n := map[string]any{
		"notificationType": "Received",
		"receipt": map[string]any{
			"timestamp": now, "processingTimeMillis": 406, "recipients": m.recipients,
			"spamVerdict": map[string]string{"status": "PASS"}, "virusVerdict": map[string]string{"status": "PASS"},
			"action": map[string]string{
				"type": "S3", "topicArn": e.topicARN, "bucketName": bucket, "objectKey": key,
			},
		},
		"mail": map[string]any{
			"timestamp": now, "source": m.sender, "messageId": m.id, "destination": m.recipients,
		},
	}
	b, err := json.Marshal(n)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.sns.Publish(e.t.Context(), &sns.PublishInput{
		TopicArn: aws.String(e.topicARN), Message: aws.String(string(b)),
		Subject: aws.String("Amazon SES Email Receipt Notification"),
	}); err != nil {
		e.t.Fatalf("Publish: %v", err)
	}
}

// objectExists reports whether the message's object is still in the bucket.
func (e *env) objectExists(id string) bool {
	e.t.Helper()
	_, err := e.s3.HeadObject(e.t.Context(), &s3.HeadObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(keyPrefix + id),
	})
	if err == nil {
		return true
	}
	var nf interface{ ErrorCode() string }
	if errors.As(err, &nf) && (nf.ErrorCode() == "NotFound" || nf.ErrorCode() == "NoSuchKey") {
		return false
	}
	e.t.Fatalf("HeadObject: %v", err)
	return false
}

// tags returns the message's object's tags as a map.
func (e *env) tags(id string) map[string]string {
	e.t.Helper()
	got, err := e.s3.GetObjectTagging(e.t.Context(), &s3.GetObjectTaggingInput{
		Bucket: aws.String(bucket), Key: aws.String(keyPrefix + id),
	})
	if err != nil {
		e.t.Fatalf("GetObjectTagging: %v", err)
	}
	m := make(map[string]string, len(got.TagSet))
	for _, t := range got.TagSet {
		m[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return m
}

// queueDepth returns the visible and in-flight message counts of a queue.
func (e *env) queueDepth(url string) (visible, inFlight int) {
	e.t.Helper()
	got, err := e.sqs.GetQueueAttributes(e.t.Context(), &sqs.GetQueueAttributesInput{
		QueueUrl: aws.String(url), AttributeNames: []sqstypes.QueueAttributeName{
			sqstypes.QueueAttributeNameApproximateNumberOfMessages,
			sqstypes.QueueAttributeNameApproximateNumberOfMessagesNotVisible,
		},
	})
	if err != nil {
		e.t.Fatalf("GetQueueAttributes: %v", err)
	}
	count := func(name sqstypes.QueueAttributeName) int {
		n, err := strconv.Atoi(got.Attributes[string(name)])
		if err != nil {
			e.t.Fatalf("queue attribute %s: %v", name, err)
		}
		return n
	}
	return count(sqstypes.QueueAttributeNameApproximateNumberOfMessages),
		count(sqstypes.QueueAttributeNameApproximateNumberOfMessagesNotVisible)
}

// stop sends SIGTERM and checks that the bridge exits 0 within SHUTDOWN_TIMEOUT plus a margin.
func (e *env) stop() {
	e.t.Helper()
	e.bridge.Kill("TERM")
	if code := e.bridge.Wait(30 * time.Second); code != 0 {
		e.t.Fatalf("bridge exited %d after SIGTERM\n%s", code, e.bridge.Logs())
	}
}

// assertNoLeak fails if the bridge's logs hold any of the canaries: addresses, subjects, bodies (invariant 1).
// The logs must hold want, a line the test expects, so the check can't pass on logs that weren't captured.
func (e *env) assertNoLeak(want string, canaries ...string) {
	e.t.Helper()
	logs := e.bridge.Logs()
	if !strings.Contains(logs, want) {
		e.t.Errorf("bridge logs lack %q, so the leak check proves nothing\n%s", want, logs)
	}
	for _, c := range canaries {
		if strings.Contains(logs, c) {
			e.t.Errorf("bridge logs hold a canary of %d bytes", len(c))
		}
	}
}
