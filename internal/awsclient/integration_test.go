// SPDX-License-Identifier: MIT

//go:build integration

package awsclient

import (
	"bytes"
	"io"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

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
	t.Setenv("AWS_SECRET_ACCESS_KEY", e.SecretAccessKey)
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
