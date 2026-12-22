// SPDX-License-Identifier: MIT

//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/dovecot"
)

const conflicts = `seslmtp_config_conflicts_total`

// h8 is the digest the bridge computes for a recipient list (design §3.4). It is never logged or put in DLQ
// attributes (design §5.2), so tests use it as a canary.
func h8(recipients ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(recipients, "\x00")))
	return hex.EncodeToString(sum[:])[:8]
}

// COMPLETION_POLICY=retain keeps a completed object, adds seslmtp-state=delivered beside the progress tag,
// and deletes the SQS message (design §3.7).
func TestRetain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.Default, false)
	e.startBridge("COMPLETION_POLICY=retain")
	id := "e2eretain"
	body, subject, text := mail(id, "retain")
	e.receive(message{id: id, sender: "sender@example.net", body: body, recipients: []string{"alice@example.com"}})
	e.waitFor("the message to complete", time.Minute, func() bool { return e.metric(completed) == 1 })

	if n := len(e.dc.Messages(t, "alice@example.com")); n != 1 {
		t.Errorf("alice has %d messages, want 1", n)
	}
	if !e.objectExists(id) {
		t.Fatal("object deleted, want kept (COMPLETION_POLICY=retain)")
	}
	tags := e.tags(id)
	// The progress tag carries this list's h8, so the h8 canaries below are the digest the bridge computes.
	if tags["seslmtp-state"] != "delivered" || !strings.HasPrefix(tags["seslmtp-v1"], h8("alice@example.com")+".") {
		t.Errorf("tags = %v, want seslmtp-state=delivered and a seslmtp-v1 progress tag with this list's h8", tags)
	}
	e.waitFor("the source queue to empty", 30*time.Second, func() bool {
		v, f := e.queueDepth(e.queueURL)
		return v == 0 && f == 0
	})
	if v, f := e.queueDepth(e.dlqURL); v+f != 0 {
		t.Errorf("DLQ holds %d messages, want 0", v+f)
	}
	e.stop()
	e.assertNoLeak(`"msg":"stopped"`, h8("alice@example.com"), tags["seslmtp-v1"], "alice@", "sender@", "example.com", "example.net", subject, text, "zq7", "xk4")
}

// A progress tag written for another recipient list (another h8) is a config_conflict: nothing is delivered,
// the object is held and kept, and the message goes to the DLQ. The release procedure then works: remove the
// hold and the progress tag together, redrive, and the message is delivered (design §3.4).
func TestConfigConflict(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.Default, false)
	e.startBridge()
	id := "e2econflict"
	body, subject, text := mail(id, "conflict")
	// h8 5a5a5a5a is not this recipient list's digest; AA is a one-byte bitmap with nothing delivered.
	const foreign = "5a5a5a5a.AA"
	if h8("alice@example.com") == foreign[:8] {
		t.Fatal("the foreign h8 is this recipient list's own")
	}
	e.receive(message{
		id: id, sender: "sender@example.net", body: body, recipients: []string{"alice@example.com"},
		tagging: "seslmtp-v1=" + foreign,
	})
	e.waitFor("the conflict to reach the DLQ", time.Minute, func() bool { return e.metric(deadLettered) == 1 })

	if n := e.metric(conflicts); n != 1 {
		t.Errorf("%s = %v, want 1", conflicts, n)
	}
	if n := e.metric(delivered); n != 0 {
		t.Errorf("%s = %v, want 0", delivered, n)
	}
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 0 {
		t.Errorf("alice has %d messages, want 0", n)
	}
	if !e.objectExists(id) {
		t.Fatal("object deleted, want held")
	}
	if tags := e.tags(id); tags["seslmtp-hold"] == "" || tags["seslmtp-v1"] != foreign {
		t.Errorf("tags = %v, want seslmtp-hold and the foreign seslmtp-v1 unchanged", tags)
	}
	e.release(id, e.conflictInDLQ(id))
	e.waitFor("the redriven message to complete", time.Minute, func() bool { return e.metric(completed) == 1 })
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 1 {
		t.Errorf("alice has %d messages after the release, want 1", n)
	}
	if e.objectExists(id) {
		t.Error("object kept after the redrive completed, want deleted")
	}
	e.waitFor("the source queue to empty", 30*time.Second, func() bool {
		v, f := e.queueDepth(e.queueURL)
		return v == 0 && f == 0
	})
	if v, f := e.queueDepth(e.dlqURL); v+f != 0 {
		t.Errorf("DLQ holds %d messages after the redrive, want 0", v+f)
	}
	if d, c := e.metric(deadLettered), e.metric(conflicts); d != 1 || c != 1 {
		t.Errorf("after the redrive %s = %v and %s = %v, want 1 and 1", deadLettered, d, conflicts, c)
	}
	e.stop()
	// Neither h8 nor a tag value is ever logged (design §5.2).
	e.assertNoLeak(id, h8("alice@example.com"), foreign[:8], "alice@", "sender@", "example.com", "example.net", subject, text, "zq7", "xk4")
}

// release follows the release procedure for a held object (design §3.4): it puts the DLQ copy, received with
// handle, back, removes seslmtp-hold and seslmtp-v1 together in one write, and redrives the DLQ to the source.
func (e *env) release(id string, handle *string) {
	e.t.Helper()
	t := e.t
	// The first notification is simulated by the pre-tagged object; the conflicting one must have left the
	// source queue before the tags go.
	e.waitFor("the source queue to empty", 30*time.Second, func() bool {
		v, f := e.queueDepth(e.queueURL)
		return v == 0 && f == 0
	})
	// Put the DLQ copy back, so the redrive can move it.
	if _, err := e.sqs.ChangeMessageVisibility(t.Context(), &sqs.ChangeMessageVisibilityInput{
		QueueUrl: aws.String(e.dlqURL), ReceiptHandle: handle, VisibilityTimeout: 0,
	}); err != nil {
		t.Fatalf("ChangeMessageVisibility DLQ: %v", err)
	}
	if _, err := e.s3.PutObjectTagging(t.Context(), &s3.PutObjectTaggingInput{
		Bucket: aws.String(bucket), Key: aws.String(keyPrefix + id), Tagging: &s3types.Tagging{TagSet: []s3types.Tag{}},
	}); err != nil {
		t.Fatalf("PutObjectTagging: %v", err)
	}
	if _, err := e.sqs.StartMessageMoveTask(t.Context(), &sqs.StartMessageMoveTaskInput{
		SourceArn: aws.String(e.dlqARN), DestinationArn: aws.String(e.queueARN),
	}); err != nil {
		t.Fatalf("StartMessageMoveTask: %v", err)
	}
}

// conflictInDLQ receives the DLQ's one message, checks it is id's config_conflict, and returns its receipt
// handle.
func (e *env) conflictInDLQ(id string) *string {
	e.t.Helper()
	t := e.t
	// This receive counts towards the redriven copy's receives: the emulator carries the count over (design
	// §3.9), so the bridge sees 2 of maxReceiveCount 3 and has one spare attempt.
	got, err := e.sqs.ReceiveMessage(t.Context(), &sqs.ReceiveMessageInput{
		QueueUrl: aws.String(e.dlqURL), WaitTimeSeconds: 2, MessageAttributeNames: []string{"All"},
	})
	if err != nil {
		t.Fatalf("ReceiveMessage DLQ: %v", err)
	}
	if len(got.Messages) != 1 {
		t.Fatalf("DLQ returned %d messages, want 1", len(got.Messages))
	}
	attrs := got.Messages[0].MessageAttributes
	for name, want := range map[string]string{"bridge_reason": "config_conflict", "bridge_ses_message_id": id} {
		if v := aws.ToString(attrs[name].StringValue); v != want {
			t.Errorf("%s = %q, want %q", name, v, want)
		}
	}
	// Neither h8 is ever put in a DLQ attribute (design §5.2).
	for name, v := range attrs {
		for _, c := range []string{h8("alice@example.com"), "5a5a5a5a"} {
			if strings.Contains(aws.ToString(v.StringValue), c) {
				t.Errorf("DLQ attribute %s holds an h8 canary of %d bytes", name, len(c))
			}
		}
	}
	return got.Messages[0].ReceiptHandle
}
