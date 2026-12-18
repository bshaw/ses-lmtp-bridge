// SPDX-License-Identifier: MIT

//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/dovecot"
)

const (
	completed    = `seslmtp_messages_finished_total{outcome="completed"}`
	deadLettered = `seslmtp_messages_finished_total{outcome="dead_lettered"}`
	retried      = `seslmtp_messages_finished_total{outcome="retry"}`
	delivered    = `seslmtp_recipients_total{result="delivered"}`
)

// mail builds a message whose subject and body are canaries that must reach the mailbox and never the logs.
func mail(id, tag string) (body, subject, text string) {
	subject = "e2e subject " + tag + " zq7"
	text = "e2e body " + tag + " xk4"
	body = "From: Sender <sender@example.net>\r\nTo: alice@example.com\r\nSubject: " + subject +
		"\r\nMessage-ID: <" + id + "@example.net>\r\n\r\n" + text + "\r\n.leading dot\r\n"
	return body, subject, text
}

// Both subscription shapes (design §2.1) deliver to every known recipient, then delete the object and the
// SQS message, and the logs hold none of the message's content or addresses.
func TestDeliver(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		raw  bool
	}{{"envelope", false}, {"raw", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, dovecot.Default, tc.raw)
			e.startBridge()
			id := "e2edeliver" + tc.name
			body, subject, text := mail(id, tc.name)
			e.receive(message{
				id: id, sender: "sender@example.net", body: body,
				recipients: []string{"alice@example.com", "carol@example.com"},
			})
			e.waitFor("the message to complete", time.Minute, func() bool { return e.metric(completed) == 1 })

			for _, user := range []string{"alice@example.com", "carol@example.com"} {
				msgs := e.dc.Messages(t, user)
				if len(msgs) != 1 {
					t.Fatalf("%s has %d messages, want 1", user, len(msgs))
				}
				// Dot-stuffing round trip: the line starting with a dot arrives unchanged.
				if !strings.Contains(msgs[0], "Subject: "+subject) || !strings.Contains(msgs[0], text+"\n.leading dot\n") {
					t.Errorf("%s's message lacks the subject or the body:\n%s", user, msgs[0])
				}
			}
			if e.objectExists(id) {
				t.Error("object kept, want deleted (COMPLETION_POLICY=delete)")
			}
			e.waitFor("the source queue to empty", 30*time.Second, func() bool {
				v, f := e.queueDepth(e.queueURL)
				return v == 0 && f == 0
			})
			if v, f := e.queueDepth(e.dlqURL); v+f != 0 {
				t.Errorf("DLQ holds %d messages, want 0", v+f)
			}
			e.stop()
			// A delivered message logs nothing of its own (design §7), so only start-up and shutdown lines appear.
			e.assertNoLeak(`"msg":"stopped"`, "alice@", "carol@", "sender@", "example.com", "example.net", subject, text, "zq7", "xk4")
		})
	}
}

// A message with a known and an unknown recipient delivers to the known one and sends the remainder to the
// DLQ with its reason, failed index and redrive deadline; the object is kept for a redrive (design §3.6).
func TestDeadLetterRemainder(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.Default, false)
	e.startBridge()
	id := "e2eremainder"
	body, subject, text := mail(id, "remainder")
	e.receive(message{
		id: id, sender: "sender@example.net", body: body,
		recipients: []string{"alice@example.com", "nobody@example.com"},
	})
	e.waitFor("the remainder to reach the DLQ", time.Minute, func() bool { return e.metric(deadLettered) == 1 })

	if n := len(e.dc.Messages(t, "alice@example.com")); n != 1 {
		t.Errorf("alice has %d messages, want 1", n)
	}
	if !e.objectExists(id) {
		t.Error("object deleted, want kept for the DLQ remainder")
	}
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
	for name, want := range map[string]string{
		"bridge_reason": "unknown_recipient", "bridge_failed_indices": "1", "bridge_ses_message_id": id,
	} {
		if v := aws.ToString(attrs[name].StringValue); v != want {
			t.Errorf("%s = %q, want %q", name, v, want)
		}
	}
	if by := aws.ToString(attrs["bridge_redrive_by"].StringValue); by == "" {
		t.Error("bridge_redrive_by missing")
	}
	e.stop()
	// The undelivered recipient is logged by index, with the SES message ID as the correlation ID.
	e.assertNoLeak(id, "alice@", "nobody@", "sender@", "example.com", "example.net", subject, text, "zq7", "xk4")
}

// A recipient whose mailbox is full gets 452 4.2.2 every time (tempfail profile): the message is released
// for a retry, never deleted (invariant 4), until SQS moves it to the DLQ after maxReceiveCount receives.
// The other recipient is delivered once and never again (invariant 3), and the object is kept for a redrive.
func TestTemporaryFailure(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.TempFail, false)
	e.startBridge()
	id := "e2etempfail"
	body, subject, text := mail(id, "tempfail")
	e.receive(message{
		id: id, sender: "sender@example.net", body: body,
		recipients: []string{"alice@example.com", "full@example.com"},
	})
	e.waitFor("SQS to move the message to the DLQ", 2*time.Minute, func() bool {
		v, f := e.queueDepth(e.dlqURL)
		return v+f == 1
	})
	if n := e.metric(retried); n != maxReceiveCount {
		t.Errorf("%s = %v, want %d", retried, n, maxReceiveCount)
	}
	if n := e.metric(deadLettered); n != 0 {
		t.Errorf("%s = %v, want 0: a temporary failure is never sent to the DLQ by the bridge", deadLettered, n)
	}
	if n := e.metric(delivered); n != 1 {
		t.Errorf("%s = %v, want 1", delivered, n)
	}
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 1 {
		t.Errorf("alice has %d messages, want 1", n)
	}
	if !e.objectExists(id) {
		t.Error("object deleted, want kept for a redrive")
	}
	got, err := e.sqs.ReceiveMessage(t.Context(), &sqs.ReceiveMessageInput{
		QueueUrl: aws.String(e.dlqURL), WaitTimeSeconds: 2, MessageAttributeNames: []string{"All"},
	})
	if err != nil {
		t.Fatalf("ReceiveMessage DLQ: %v", err)
	}
	if len(got.Messages) != 1 {
		t.Fatalf("DLQ returned %d messages, want 1", len(got.Messages))
	}
	if _, ok := got.Messages[0].MessageAttributes["bridge_reason"]; ok {
		t.Error("DLQ message has bridge_reason, want SQS's own move without bridge attributes")
	}
	e.stop()
	// Dovecot's reply text ("Quota exceeded ...") is discarded by the parser (invariant 1).
	e.assertNoLeak(id, "Quota exceeded", "alice@", "full@", "sender@", "example.com", "example.net", subject, text, "zq7", "xk4")
}
