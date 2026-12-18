// SPDX-License-Identifier: MIT

//go:build integration

package awsclient

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/emulator"
)

// The real SDK stack, through the PQ-only proxy, reaches SQS and S3 (design §10).
func TestIntegrationRoundTrip(t *testing.T) {
	e := emulator.Start(t)
	isolate(t)
	t.Setenv("AWS_ENDPOINT_URL", e.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", e.AccessKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", e.SecretAccessKey)
	c, err := New(t.Context(), Options{Region: e.Region, RootCAs: e.RootCAs})
	if err != nil {
		t.Fatal(err)
	}

	q, err := c.SQS.CreateQueue(t.Context(), &sqs.CreateQueueInput{QueueName: aws.String("roundtrip")})
	if err != nil {
		t.Fatalf("CreateQueue: %v (class %v)", err, Classify(err))
	}
	if _, err := c.SQS.SendMessage(t.Context(), &sqs.SendMessageInput{
		QueueUrl: q.QueueUrl, MessageBody: aws.String("hello"),
	}); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	got, err := c.SQS.ReceiveMessage(t.Context(), &sqs.ReceiveMessageInput{QueueUrl: q.QueueUrl, WaitTimeSeconds: 1})
	if err != nil {
		t.Fatalf("ReceiveMessage: %v", err)
	}
	if len(got.Messages) != 1 || aws.ToString(got.Messages[0].Body) != "hello" {
		t.Fatalf("ReceiveMessage = %d messages, want the one sent", len(got.Messages))
	}

	body := []byte("line one\r\n.leading dot\r\nbare\nLF\x00NUL\r\n")
	if _, err := c.S3.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("roundtrip")}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, err := c.S3.PutObject(t.Context(), &s3.PutObjectInput{
		Bucket: aws.String("roundtrip"), Key: aws.String("inbound/m1"), Body: bytes.NewReader(body),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	obj, err := c.S3.GetObject(t.Context(), &s3.GetObjectInput{
		Bucket: aws.String("roundtrip"), Key: aws.String("inbound/m1"),
	})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	defer func() { _ = obj.Body.Close() }()
	b, err := io.ReadAll(obj.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, body) {
		t.Fatalf("GetObject body differs from what was put")
	}
}

// Rejected keys classify as auth on both services.
func TestIntegrationWrongKey(t *testing.T) {
	e := emulator.Start(t)
	isolate(t)
	t.Setenv("AWS_ENDPOINT_URL", e.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", e.AccessKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", "not-"+e.SecretAccessKey)
	c, err := New(t.Context(), Options{Region: e.Region, RootCAs: e.RootCAs})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.SQS.ListQueues(t.Context(), &sqs.ListQueuesInput{})
	if got := Classify(err); got != ClassAuth {
		t.Errorf("SQS with a wrong key: class %v, want %v (err %v)", got, ClassAuth, err)
	}
	_, err = c.S3.ListBuckets(t.Context(), &s3.ListBucketsInput{})
	if got := Classify(err); got != ClassAuth {
		t.Errorf("S3 with a wrong key: class %v, want %v (err %v)", got, ClassAuth, err)
	}
}

// Without the proxy's CA the client refuses the endpoint and never sends a request.
func TestIntegrationUntrustedEndpoint(t *testing.T) {
	e := emulator.Start(t)
	isolate(t)
	t.Setenv("AWS_ENDPOINT_URL", e.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", e.AccessKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", e.SecretAccessKey)
	c, err := New(t.Context(), Options{Region: e.Region})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.SQS.ListQueues(t.Context(), &sqs.ListQueuesInput{})
	if err == nil {
		t.Fatal("ListQueues succeeded against an endpoint signed by an untrusted CA")
	}
	if got := Classify(err); got != ClassNetwork {
		t.Errorf("class %v, want %v (err %v)", got, ClassNetwork, err)
	}
}

// faultEnv starts an emulator for fault tests and returns it with a constructor for fresh clients. Every
// call gets a fresh client: the SDK keeps the clock offset it learns from a response's Date on the client and
// applies it to later calls, so a shared client would carry one case's skew into the next.
func faultEnv(t *testing.T) (*emulator.Emulator, func(*testing.T) *Clients) {
	t.Helper()
	e := emulator.Start(t)
	isolate(t)
	t.Setenv("AWS_ENDPOINT_URL", e.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", e.AccessKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", e.SecretAccessKey)
	return e, func(t *testing.T) *Clients {
		t.Helper()
		c, err := New(t.Context(), Options{Region: e.Region, RootCAs: e.RootCAs})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
}

func listQueues(ctx context.Context, c *Clients) error {
	_, err := c.SQS.ListQueues(ctx, &sqs.ListQueuesInput{})
	return err //nolint:wrapcheck // Classify must see the SDK's error as the service packages do.
}

// The SDK's standard retryer makes three attempts at a retryable error.
const attempts = 3

func hourAhead(f emulator.Fault) emulator.Fault { f.DateOffset = time.Hour; return f }

// Faults injected at the proxy reach Classify through the real SDK stack, retries included (design §10).
func TestIntegrationFaults(t *testing.T) { //nolint:paralleltest // faultEnv calls t.Setenv.
	e, clients := faultEnv(t)
	if _, err := clients(t).S3.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("faults")}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	sqsCall := listQueues
	s3Call := func(ctx context.Context, c *Clients) error {
		_, err := c.S3.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String("faults")})
		return err //nolint:wrapcheck // Classify must see the SDK's error as the service packages do.
	}
	//nolint:paralleltest // The cases share the proxy's fault rule, and t.Setenv rules out parallel subtests.
	for _, tc := range []struct {
		name  string
		call  func(context.Context, *Clients) error
		fault emulator.Fault
		first int // how many attempts get the fault; 0 means all
		class Class
		tries int // attempts that reach the proxy; 0 means any number
	}{
		{"sqs throttle", sqsCall, emulator.SQSError(http.StatusBadRequest, "ThrottlingException"), 0, ClassThrottle, attempts},
		{"sqs throttle then ok", sqsCall, emulator.SQSError(http.StatusBadRequest, "ThrottlingException"), 1, ClassOther, 2},
		{"sqs over limit", sqsCall, emulator.SQSError(http.StatusForbidden, "OverLimit"), 0, ClassThrottle, 1},
		{"sqs 500", sqsCall, emulator.SQSError(http.StatusInternalServerError, "InternalError"), 0, ClassServer, attempts},
		{"sqs 503 then ok", sqsCall, emulator.SQSError(http.StatusServiceUnavailable, "ServiceUnavailable"), 2, ClassOther, 3},
		// The SDK retries a skew error after correcting its clock, so the count isn't pinned.
		{"sqs skewed signature", sqsCall, hourAhead(emulator.SQSError(http.StatusBadRequest, "InvalidSignatureException")), 0, ClassClockSkew, 0},
		{"sqs bad signature", sqsCall, emulator.SQSError(http.StatusBadRequest, "InvalidSignatureException"), 0, ClassAuth, 1},
		{"sqs invalid parameter", sqsCall, emulator.SQSError(http.StatusBadRequest, "InvalidParameterValue"), 0, ClassClient, 1},
		{"s3 not found", s3Call, emulator.S3Error(http.StatusNotFound, "NoSuchBucket"), 0, ClassClient, 1},
		{"sqs dropped", sqsCall, emulator.Fault{Action: emulator.Drop}, 0, ClassNetwork, attempts},
		{"sqs dropped then ok", sqsCall, emulator.Fault{Action: emulator.Drop}, 1, ClassOther, 2},
		{"sqs skewed date only", sqsCall, emulator.Fault{DateOffset: time.Hour}, 0, ClassOther, 1},
		{"s3 slow down", s3Call, emulator.S3Error(http.StatusServiceUnavailable, "SlowDown"), 0, ClassThrottle, attempts},
		{"s3 500", s3Call, emulator.S3Error(http.StatusInternalServerError, "InternalError"), 0, ClassServer, attempts},
		{"s3 too skewed", s3Call, hourAhead(emulator.S3Error(http.StatusForbidden, "RequestTimeTooSkewed")), 0, ClassClockSkew, 0},
		{"s3 access denied", s3Call, emulator.S3Error(http.StatusForbidden, "AccessDenied"), 0, ClassAuth, 1},
		{"s3 dropped", s3Call, emulator.Fault{Action: emulator.Drop}, 0, ClassNetwork, attempts},
		// A body cut off after a 200 is a network failure, but the SDK doesn't retry it.
		{"s3 truncated", s3Call, emulator.Fault{Action: emulator.Truncate}, 0, ClassNetwork, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := clients(t)
			var n atomic.Int32
			e.SetFaults(func(*http.Request) emulator.Fault {
				if i := n.Add(1); tc.first == 0 || int(i) <= tc.first {
					return tc.fault
				}
				return emulator.Fault{}
			})
			defer e.SetFaults(nil)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			err := tc.call(ctx, c)
			if got := Classify(err); got != tc.class || (tc.class == ClassOther) != (err == nil) {
				t.Errorf("class %v (err %v), want %v", got, err, tc.class)
			}
			// A truncated body follows a 200; without the 200 the proxy dropped the response instead.
			if tc.fault.Action == emulator.Truncate && Status(err) != http.StatusOK {
				t.Errorf("status %d, want the 200 the cut-off body followed", Status(err))
			}
			if got := int(n.Load()); tc.tries != 0 && got != tc.tries {
				t.Errorf("%d attempts reached the proxy, want %d", got, tc.tries)
			}
		})
	}
}

// DropAfter: SendMessage takes effect but its response is lost, so every retry sends again.
func TestIntegrationFaultDropAfter(t *testing.T) { //nolint:paralleltest // faultEnv calls t.Setenv.
	e, clients := faultEnv(t)
	c := clients(t)
	q, err := c.SQS.CreateQueue(t.Context(), &sqs.CreateQueueInput{QueueName: aws.String("dropped-after")})
	if err != nil {
		t.Fatalf("CreateQueue: %v", err)
	}
	var sends atomic.Int32
	e.SetFaults(func(r *http.Request) emulator.Fault {
		if emulator.SQSOp(r) != "SendMessage" {
			return emulator.Fault{}
		}
		sends.Add(1)
		return emulator.Fault{Action: emulator.DropAfter}
	})
	defer e.SetFaults(nil)
	_, err = c.SQS.SendMessage(t.Context(), &sqs.SendMessageInput{QueueUrl: q.QueueUrl, MessageBody: aws.String("m")})
	if Classify(err) != ClassNetwork || sends.Load() != attempts {
		t.Fatalf("SendMessage: class %v after %d attempts (err %v), want %v after %d",
			Classify(err), sends.Load(), err, ClassNetwork, attempts)
	}
	a, err := c.SQS.GetQueueAttributes(t.Context(), &sqs.GetQueueAttributesInput{
		QueueUrl: q.QueueUrl, AttributeNames: []types.QueueAttributeName{types.QueueAttributeNameApproximateNumberOfMessages},
	})
	if err != nil {
		t.Fatalf("GetQueueAttributes: %v", err)
	}
	if got := a.Attributes[string(types.QueueAttributeNameApproximateNumberOfMessages)]; got != strconv.Itoa(attempts) {
		t.Errorf("queue holds %s messages, want %d: one per attempt the emulator acted on", got, attempts)
	}
}

// The SDK keeps the clock offset it learns from a skewed response and signs later calls with it.
func TestIntegrationFaultSkewCarried(t *testing.T) { //nolint:paralleltest // faultEnv calls t.Setenv.
	e, clients := faultEnv(t)
	c := clients(t)
	var dates []time.Time
	var mu sync.Mutex
	e.SetFaults(func(r *http.Request) emulator.Fault {
		d, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
		if err == nil {
			mu.Lock()
			dates = append(dates, d)
			mu.Unlock()
		}
		return hourAhead(emulator.SQSError(http.StatusBadRequest, "InvalidSignatureException"))
	})
	defer e.SetFaults(nil)
	_ = listQueues(t.Context(), c)
	mu.Lock()
	first := len(dates)
	mu.Unlock()
	_ = listQueues(t.Context(), c)
	mu.Lock()
	defer mu.Unlock()
	if first == 0 || len(dates) <= first {
		t.Fatalf("saw %d signed requests in the first call and %d in all", first, len(dates))
	}
	if off := time.Until(dates[0]); off > time.Minute || off < -time.Minute {
		t.Errorf("first request signed %v from now, want now", off)
	}
	if off := time.Until(dates[first]); off < 55*time.Minute {
		t.Errorf("the next call's first request signed %v from now, want the learned hour", off)
	}
}

// A request held past the caller's deadline is a network failure, not a cancellation.
func TestIntegrationFaultDeadline(t *testing.T) { //nolint:paralleltest // faultEnv calls t.Setenv.
	e, clients := faultEnv(t)
	e.SetFaults(func(*http.Request) emulator.Fault { return emulator.Fault{Delay: time.Minute} })
	defer e.SetFaults(nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := listQueues(ctx, clients(t)); Classify(err) != ClassNetwork {
		t.Errorf("delayed past the deadline: class %v (err %v), want %v", Classify(err), err, ClassNetwork)
	}
}
