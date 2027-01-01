// SPDX-License-Identifier: MIT

package bridge

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/mailbox"
	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
	"github.com/bshaw/ses-lmtp-bridge/internal/progress"
	"github.com/bshaw/ses-lmtp-bridge/internal/queue"
)

var errAWS = errors.New("aws failure")

func wantDLQ(t *testing.T, s *fakeSettler, reason string, indices ...int) {
	t.Helper()
	got := s.dlq()
	if len(got) != 1 || got[0].Reason != reason || !slices.Equal(got[0].FailedIndices, indices) ||
		got[0].SESMessageID != testID || !got[0].RedriveBy.Equal(testReceived.Add(testWindow)) {
		t.Errorf("DLQ entries %+v, want one with reason %s, indices %v", got, reason, indices)
	}
}

func TestDeliverAndComplete(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(e *env) { e.lm.group = true; e.obj.checksummed = false })
	e.handle(note{rcpts: []string{"alice@example.com", "bob+x@example.com"}}.body(t))
	e.wantOps("tags", "get", "deliver", "tags", "put_tags", "delete_object", "delete_message")
	if e.obj.deletedWith != testETag {
		t.Errorf("deleted with ETag %q", e.obj.deletedWith)
	}
	got := e.lm.messages()
	if len(got) != 1 || len(got[0].Recipients) != 2 || got[0].BodySize != int64(len(testBody)) ||
		got[0].TraceID != "" || got[0].Sender.IsNull() {
		t.Errorf("LMTP message %+v", got)
	}
	if e.lm.bodies[0] != testBody {
		t.Error("body not passed through")
	}
	e.wantMetric(`seslmtp_messages_finished_total{outcome="completed"}`, "1")
	e.wantMetric(`seslmtp_recipients_total{result="delivered"}`, "2")
	e.wantMetric(`seslmtp_lmtp_tls_groups_total{group="X25519MLKEM768"}`, "1")
	e.wantMetric(`seslmtp_unvalidated_bodies_total`, "1")
	e.wantMetric(`seslmtp_last_delivery_timestamp_seconds`, strconv.FormatFloat(float64(e.now.Unix()), 'g', -1, 64))
}

// TestCase1Duplicate covers §9 cases 1 and 3: every recipient already tagged, so nothing is delivered and
// the message completes.
func TestCase1Duplicate(t *testing.T) {
	t.Parallel()
	body := note{rcpts: []string{"alice@example.com", "bob@example.com"}}.body(t)
	e := newEnv(t)
	e.obj.tags = deliveredTags(t, body, 2, nil, 0, 1)
	e.handle(body)
	e.wantOps("tags", "head", "tags", "delete_object", "delete_message")
	if len(e.lm.messages()) != 0 {
		t.Error("delivered again")
	}
}

// TestCase5TempAndDelivered covers §9 case 5: tag the 250, release for the 4xx, no DLQ.
func TestCase5TempAndDelivered(t *testing.T) {
	t.Parallel()
	body := note{rcpts: []string{"alice@example.com", "bob@example.com"}}.body(t)
	e := newEnv(t)
	e.lm.results = []lmtp.Result{{Outcome: lmtp.Delivered}, temp(lmtp.ReasonTempReply, 451)}
	s := e.handle(body)
	e.wantOps("tags", "get", "deliver", "tags", "put_tags", "release")
	if got := delivered(e.readTags(body, 2)); !slices.Equal(got, []int{0}) {
		t.Errorf("tagged %v", got)
	}
	if len(s.dlq()) != 0 {
		t.Error("DLQ send on a temporary failure")
	}
	e.wantMetric(`seslmtp_recipients_total{result="temp_failed"}`, "1")
	e.wantMetric(`seslmtp_messages_finished_total{outcome="retry"}`, "1")

	// The retry delivers only the 4xx recipient.
	e.lm.results = nil
	e.handle(body)
	if got := e.lm.messages(); len(got) != 2 || len(got[1].Recipients) != 1 {
		t.Errorf("retry sent %d recipients", len(got[1].Recipients))
	}
	if !e.obj.missing {
		t.Error("not completed on retry")
	}
}

// TestCase6PermRemainder covers §9 case 6: tag the others, DLQ remainder, object kept.
func TestCase6PermRemainder(t *testing.T) {
	t.Parallel()
	body := note{rcpts: []string{"alice@example.com", "bob@example.com", "carol@example.com"}}.body(t)
	e := newEnv(t)
	e.lm.results = []lmtp.Result{{Outcome: lmtp.Delivered}, perm(lmtp.ReasonRcptRejected, 550), perm(lmtp.ReasonRejected, 554)}
	s := e.handle(body)
	e.wantOps("tags", "get", "deliver", "tags", "put_tags", "dlq", "delete_message")
	wantDLQ(t, s, "rcpt_rejected", 1, 2)
	if e.obj.missing {
		t.Error("object deleted with a permanent failure")
	}
	e.wantMetric(`seslmtp_dlq_sends_total{reason="rcpt_rejected"}`, "1")
	e.wantMetric(`seslmtp_messages_finished_total{outcome="dead_lettered"}`, "1")

	// Redelivery of the same SQS message (DeleteMessage lost) doesn't send the remainder again.
	e.lm.results = []lmtp.Result{perm(lmtp.ReasonRcptRejected, 550), perm(lmtp.ReasonRejected, 554)}
	s = e.handle(body)
	if len(s.dlq()) != 0 {
		t.Error("remainder sent twice for one SQS message")
	}
	// A redrive (a new SQS message ID) sends it again.
	s = e.handleCtx(t.Context(), body, "redriven-1")
	wantDLQ(t, s, "rcpt_rejected", 1, 2)
}

func TestUnknownRecipients(t *testing.T) {
	t.Parallel()
	mixed := note{rcpts: []string{"alice@example.com", "nobody@example.com"}}.body(t)
	for _, tc := range []struct {
		name    string
		policy  mailbox.Policy
		body    string
		ops     []string
		dlq     []int
		missing bool
	}{
		{
			"case 7 all unknown", mailbox.DeliverKnown, note{rcpts: []string{"nobody@example.com"}}.body(t),
			[]string{"tags", "dlq", "delete_message"},
			[]int{0},
			false,
		},
		{
			"case 8 deliver_known", mailbox.DeliverKnown, mixed,
			[]string{"tags", "get", "deliver", "tags", "put_tags", "dlq", "delete_message"},
			[]int{1},
			false,
		},
		{"case 8 dlq", mailbox.DLQ, mixed, []string{"tags", "dlq", "delete_message"}, []int{1}, false},
		{
			"case 8 drop", mailbox.Drop, mixed,
			[]string{"tags", "get", "deliver", "tags", "put_tags", "delete_object", "delete_message"},
			nil, true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, func(e *env) { e.mbox.Unknown = tc.policy })
			s := e.handle(tc.body)
			e.wantOps(tc.ops...)
			if tc.dlq != nil {
				wantDLQ(t, s, "unknown_recipient", tc.dlq...)
			}
			if e.obj.missing != tc.missing {
				t.Errorf("object deleted %v", e.obj.missing)
			}
		})
	}
}

// TestCase34Dedupe covers §9 case 34: two aliases with one target are delivered once and both tagged.
func TestCase34Dedupe(t *testing.T) {
	t.Parallel()
	body := note{rcpts: []string{"alice@example.com", "postmaster@example.com", "bob@example.com"}}.body(t)
	e := newEnv(t)
	e.lm.results = []lmtp.Result{{Outcome: lmtp.Delivered}, temp(lmtp.ReasonTempReply, 451)}
	e.handle(body)
	if got := e.lm.messages(); len(got[0].Recipients) != 2 {
		t.Errorf("RCPT count %d", len(got[0].Recipients))
	}
	if got := delivered(e.readTags(body, 3)); !slices.Equal(got, []int{0, 1}) {
		t.Errorf("tagged %v", got)
	}
	e.wantMetric(`seslmtp_recipients_total{result="deduped"}`, "1")
	e.wantMetric(`seslmtp_recipients_total{result="delivered"}`, "2")
}

// TestCase49BadRecipient covers §9 case 49 and §3.2 step 3.
func TestCase49BadRecipient(t *testing.T) {
	t.Parallel()
	body := note{rcpts: []string{"a..b@example.com", "alice@example.com"}}.body(t)
	e := newEnv(t)
	s := e.handle(body)
	wantDLQ(t, s, "bad_recipient", 0)
	if got := e.lm.messages(); len(got) != 1 || len(got[0].Recipients) != 1 {
		t.Error("the valid recipient wasn't delivered alone")
	}

	// Only bad recipients left: nothing is sent.
	e2 := newEnv(t)
	e2.obj.tags = deliveredTags(t, body, 2, nil, 1)
	s = e2.handle(body)
	e2.wantOps("tags", "dlq", "delete_message")
	wantDLQ(t, s, "bad_recipient", 0)

	// A bad recipient the tag marks delivered stays delivered (invariant 3): the message completes.
	e3 := newEnv(t)
	e3.obj.tags = deliveredTags(t, body, 2, nil, 0, 1)
	e3.handle(body)
	e3.wantOps("tags", "head", "tags", "delete_object", "delete_message")
}

func TestDetailTooLong(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 60)
	e := newEnv(t, func(e *env) {
		e.mbox.Mailboxes = append(e.mbox.Mailboxes, mailbox.Entry{
			Source: "dave@example.com", Target: strings.Repeat("d", 62) + "@example.com",
		})
	})
	s := e.handle(note{rcpts: []string{"dave+" + long[:3] + "@example.com"}}.body(t))
	wantDLQ(t, s, "bad_recipient", 0)
}

func TestVerdicts(t *testing.T) {
	t.Parallel()
	two := []string{"a..b@example.com", "alice@example.com"}
	for _, tc := range []struct {
		name         string
		virus, spam  config.VerdictAction
		vStat, sStat string
		reason       string
		ops          []string
	}{
		{
			"case 50 virus dlq", config.DeadLetter, config.Deliver, "FAIL", "PASS", "virus",
			[]string{"dlq", "delete_message"},
		},
		{"spam dlq", config.Deliver, config.DeadLetter, "PASS", "FAIL", "spam", []string{"dlq", "delete_message"}},
		{
			"virus wins over spam", config.DeadLetter, config.DeadLetter, "FAIL", "FAIL", "virus",
			[]string{"dlq", "delete_message"},
		},
		{
			"case 50 virus drop", config.Drop, config.DeadLetter, "FAIL", "FAIL", "",
			[]string{"tags", "head", "tags", "delete_object", "delete_message"},
		},
		{
			"virus deliver", config.Deliver, config.Deliver, "FAIL", "FAIL", "bad_recipient",
			[]string{"tags", "get", "deliver", "tags", "put_tags", "dlq", "delete_message"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, func(e *env) { e.cfg.Virus, e.cfg.Spam = tc.virus, tc.spam })
			s := e.handle(note{rcpts: two, virus: tc.vStat, spam: tc.sStat}.body(t))
			e.wantOps(tc.ops...)
			if tc.reason == "" {
				if len(s.dlq()) != 0 {
					t.Error("DLQ send")
				}
				e.wantMetric(`seslmtp_recipients_total{result="dropped_by_policy"}`, "2")
				return
			}
			got := s.dlq()
			if len(got) != 1 || got[0].Reason != tc.reason {
				t.Errorf("DLQ %+v, want reason %s", got, tc.reason)
			}
			e.wantMetric(`seslmtp_verdicts_total{type="virus",status="`+strings.ToLower(tc.vStat)+`"}`, "1")
		})
	}
}

func TestBadNotification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body, reason, id string
	}{
		{"case 23 invalid JSON", "{", "bad_notification", ""},
		{"case 28 empty recipients", note{noRecipients: true}.body(t), "bad_notification", testID},
		{"case 33 CR in recipient", note{rcpts: []string{"a\r@example.com"}}.body(t), "bad_notification", testID},
		{"case 22 unsupported", strings.Replace(note{}.body(t), `"Received"`, `"Bounce"`, 1), "unsupported_notification", testID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			s := e.handle(tc.body)
			e.wantOps("dlq", "delete_message")
			got := s.dlq()
			if len(got) != 1 || got[0].Reason != tc.reason || got[0].SESMessageID != tc.id {
				t.Errorf("DLQ %+v", got)
			}
		})
	}
}

// Every DLQ send carries bridge_redrive_by = mail.timestamp + RedriveWindow (design §3.10), a rejected
// notification's too when it decoded. A timestamp after the clock counts as the clock; none leaves it out.
func TestRedriveBy(t *testing.T) {
	t.Parallel()
	want := testReceived.Add(testWindow)
	for _, tc := range []struct {
		name string
		body string
		want time.Time
	}{
		{"virus", note{virus: "FAIL"}.body(t), want},
		{"bad notification", note{noRecipients: true}.body(t), want},
		{"unsupported", strings.Replace(note{}.body(t), `"Received"`, `"Bounce"`, 1), want},
		{"undecoded", "{", time.Time{}},
		{"no timestamp", note{virus: "FAIL", received: noTimestamp}.body(t), time.Time{}},
		{"unreadable timestamp", note{virus: "FAIL", received: 1}.body(t), time.Time{}},
		{"offset", note{virus: "FAIL", received: "2026-12-14T12:59:00+01:00"}.body(t), want},
		{"future", note{virus: "FAIL", received: "2026-12-15T00:00:00Z"}.body(t), time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC).Add(testWindow)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			got := e.handle(tc.body).dlq()
			if len(got) != 1 || !got[0].RedriveBy.Equal(tc.want) || got[0].RedriveBy.IsZero() != tc.want.IsZero() {
				t.Errorf("DLQ %+v, want RedriveBy %v", got, tc.want)
			}
		})
	}
}

// TestCase21Subscription covers §9 case 21.
func TestCase21Subscription(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.handle(`{"Type":"SubscriptionConfirmation","TopicArn":"arn:aws:sns:eu-west-1:111122223333:ses-inbound",` +
		`"SubscribeURL":"https://sns.example.com/"}`)
	e.wantOps("delete_message")
	e.wantMetric(`seslmtp_messages_finished_total{outcome="confirmation"}`, "1")

	e2 := newEnv(t)
	s := &fakeSettler{rec: e2.rec}
	s.fail("delete_message", errAWS)
	e2.b.Handle(t.Context(), Message{ID: testSQSID, Body: `{"Type":"UnsubscribeConfirmation"}`, Settle: s})
	e2.wantMetric(`seslmtp_messages_finished_total{outcome="retry"}`, "1")
}

// TestCase56SetupNotification covers §9 case 56: only the SQS message is deleted, with no S3 call, LMTP
// transaction or DLQ send.
func TestCase56SetupNotification(t *testing.T) {
	t.Parallel()
	body := `{"notificationType":"Received","mail":{"messageId":"AMAZON_SES_SETUP_NOTIFICATION"},` +
		`"receipt":{"action":{"type":"S3","topicArn":"arn:aws:sns:eu-west-1:111122223333:ses-inbound",` +
		`"bucketName":"example-inbound-mail","objectKey":"AMAZON_SES_SETUP_NOTIFICATION"}}}`
	e := newEnv(t)
	e.handle(body)
	e.wantOps("delete_message")
	e.wantMetric(`seslmtp_messages_finished_total{outcome="setup"}`, "1")

	e2 := newEnv(t)
	s := &fakeSettler{rec: e2.rec}
	s.fail("delete_message", errAWS)
	e2.b.Handle(t.Context(), Message{ID: testSQSID, Body: body, Settle: s})
	e2.wantMetric(`seslmtp_messages_finished_total{outcome="setup"}`, "0")
	e2.wantMetric(`seslmtp_messages_finished_total{outcome="retry"}`, "1")
}

func TestObjectProblems(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		edit   func(o *fakeObjects)
		reason string
	}{
		{"case 19 encrypted", func(o *fakeObjects) { o.encrypted = true }, "encrypted_object_unsupported"},
		{"case 38 zero bytes", func(o *fakeObjects) { o.body = "" }, "bad_object"},
		{"case 39 too large", func(o *fakeObjects) { o.size = 48<<20 + 1 }, "too_large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			tc.edit(e.obj)
			s := e.handle(note{}.body(t))
			e.wantOps("tags", "get", "dlq", "delete_message")
			wantDLQ(t, s, tc.reason, 0)
			if e.obj.missing {
				t.Error("object deleted")
			}
		})
	}
}

// TestCase17NoSuchKey covers §9 case 17 and the NoSuchKey rule of §3.4.
func TestCase17NoSuchKey(t *testing.T) {
	t.Parallel()
	t.Run("no memory: object_missing", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.missing = true
		s := e.handle(note{rcpts: []string{"alice@example.com", "bob@example.com"}}.body(t))
		wantDLQ(t, s, "object_missing", 0, 1)
		e.wantMetric("seslmtp_objects_missing_total", "1")
	})
	t.Run("completed with the same h8: done", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		body := note{}.body(t)
		e.handle(body)
		s := e.handle(body) // the object is gone now
		if len(s.dlq()) != 0 {
			t.Error("a completed object counted as missing")
		}
		e.wantMetric(`seslmtp_messages_finished_total{outcome="completed"}`, "2")
	})
	t.Run("completed with another h8: config_conflict", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.handle(note{}.body(t))
		s := e.handle(note{rcpts: []string{"bob@example.com"}}.body(t))
		wantDLQ(t, s, "config_conflict")
		e.wantMetric("seslmtp_config_conflicts_total", "1")
	})
	t.Run("missing at GetObject", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.fail("get", objstore.ErrNoSuchKey)
		s := e.handle(note{}.body(t))
		wantDLQ(t, s, "object_missing", 0)
	})
	t.Run("missing at the tag write after delivery", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.fail("put_tags", objstore.ErrNoSuchKey)
		s := e.handle(note{rcpts: []string{"alice@example.com", "nobody@example.com"}}.body(t))
		wantDLQ(t, s, "object_missing", 1)
	})
	t.Run("missing at HeadObject", func(t *testing.T) {
		t.Parallel()
		body := note{}.body(t)
		e := newEnv(t)
		e.obj.tags = deliveredTags(t, body, 1, nil, 0)
		e.obj.fail("head", objstore.ErrNoSuchKey)
		s := e.handle(body)
		wantDLQ(t, s, "object_missing")
	})
}

func TestConfigConflict(t *testing.T) {
	t.Parallel()
	other := note{rcpts: []string{"bob@example.com"}}.body(t)
	body := note{}.body(t)
	t.Run("hold written", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.tags = deliveredTags(t, other, 1, nil, 0)
		s := e.handle(body)
		e.wantOps("tags", "put_tags", "dlq", "delete_message")
		wantDLQ(t, s, "config_conflict")
		if p := e.readTags(other, 1); !p.Held {
			t.Error("no hold")
		}
		if len(e.lm.messages()) != 0 {
			t.Error("delivered on a conflict")
		}
	})
	t.Run("hold already there", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.tags = append(deliveredTags(t, other, 1, nil, 0), progress.Tag{Key: progress.KeyHold, Value: "1"})
		e.handle(body)
		e.wantOps("tags", "dlq", "delete_message")
	})
	t.Run("hold write fails", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.tags = deliveredTags(t, other, 1, nil, 0)
		e.obj.fail("put_tags", errAWS)
		s := e.handle(body)
		wantDLQ(t, s, "config_conflict")
		e.wantMetric("seslmtp_hold_failed_total", "1")
	})
	t.Run("no room for the hold", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.tags = deliveredTags(t, other, 1, foreign(9), 0)
		s := e.handle(body)
		e.wantOps("tags", "dlq", "delete_message")
		wantDLQ(t, s, "config_conflict")
		e.wantMetric("seslmtp_hold_failed_total", "1")
	})
	t.Run("conflict on the fresh read after delivery", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		calls := 0
		e.obj.onTags = func() {
			if calls++; calls == 2 {
				e.obj.mu.Lock()
				e.obj.tags = deliveredTags(t, other, 1, nil, 0)
				e.obj.mu.Unlock()
			}
		}
		s := e.handle(body)
		e.wantOps("tags", "get", "deliver", "tags", "put_tags", "dlq", "delete_message")
		wantDLQ(t, s, "config_conflict")
	})
}

func foreign(n int) []progress.Tag {
	var out []progress.Tag
	for i := range n {
		out = append(out, progress.Tag{Key: "foreign-" + string(rune('a'+i)), Value: "v"})
	}
	return out
}

// TestCase42TagCapacity covers §9 case 42.
func TestCase42TagCapacity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.obj.tags = foreign(10)
	s := e.handle(note{}.body(t))
	e.wantOps("tags", "dlq", "delete_message")
	wantDLQ(t, s, "tag_capacity")

	// A tag added between the check and the write: the delivery can't be recorded, so it's retried.
	e2 := newEnv(t)
	e2.obj.tags = foreign(9)
	calls := 0
	e2.obj.onTags = func() {
		if calls++; calls == 2 {
			e2.obj.mu.Lock()
			e2.obj.tags = foreign(10)
			e2.obj.mu.Unlock()
		}
	}
	s = e2.handle(note{}.body(t))
	e2.wantOps("tags", "get", "deliver", "tags", "release")
	if len(s.dlq()) != 0 {
		t.Error("DLQ send")
	}
	e2.wantMetric("seslmtp_recording_failed_total", "1")
}

func TestRetain(t *testing.T) {
	t.Parallel()
	body := note{}.body(t)
	e := newEnv(t, func(e *env) { e.cfg.Completion = config.Retain })
	e.handle(body)
	e.wantOps("tags", "get", "deliver", "tags", "put_tags", "delete_message")
	if p := e.readTags(body, 1); !p.Retained || e.obj.missing {
		t.Errorf("retained %v, deleted %v", p.Retained, e.obj.missing)
	}
	// A duplicate needs no HeadObject and no write.
	e.handle(body)
	e.wantOps("tags", "get", "deliver", "tags", "put_tags", "delete_message",
		"tags", "tags", "delete_message")
}

func TestHeldOrUnreadableNotDeleted(t *testing.T) {
	t.Parallel()
	body := note{}.body(t)
	for _, extra := range []progress.Tag{
		{Key: progress.KeyHold, Value: "1"},
		{Key: "seslmtp-v9", Value: "x"},
	} {
		e := newEnv(t)
		e.obj.tags = []progress.Tag{extra}
		e.handle(body)
		e.wantOps("tags", "get", "deliver", "tags", "put_tags", "delete_message")
		if e.obj.missing {
			t.Errorf("%s: object deleted", extra.Key)
		}
		want := "0"
		if extra.Key != progress.KeyHold {
			want = "1"
		}
		e.wantMetric("seslmtp_unreadable_tags_total", want)
	}
}

func TestDeleteObjectFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		ops  []string
	}{
		{"412 changed", objstore.ErrChanged, []string{"release"}},
		{"other error", errAWS, []string{"release"}},
		{"already gone", objstore.ErrNoSuchKey, []string{"delete_message"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.obj.fail("delete_object", tc.err)
			e.handle(note{}.body(t))
			e.wantOps(append([]string{"tags", "get", "deliver", "tags", "put_tags", "delete_object"}, tc.ops...)...)
		})
	}
}

// unclearDelete is an object whose first conditional delete returns err, after taking effect or not.
type unclearDelete struct {
	*fakeObjects
	err   error
	takes bool
	calls int
}

func (o *unclearDelete) Delete(ctx context.Context, r objstore.Ref, etag string) error {
	err := error(nil)
	if o.calls++; o.calls > 1 || o.takes {
		err = o.fakeObjects.Delete(ctx, r, etag)
	}
	if o.calls == 1 {
		return o.err
	}
	return err
}

// TestDeleteObjectUnclear checks what the next attempt makes of a delete that failed (design §3.4). One whose
// answer was lost may have taken effect, so an object that is then gone is done, not object_missing. One that S3
// refused because the object changed proves nothing about the new object, so losing that one is still reported.
func TestDeleteObjectUnclear(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		err     error
		takes   bool // the delete took effect
		vanish  bool // the object is gone by the next attempt anyway
		ops     []string
		missing string
	}{
		{"answer lost, deleted", errAWS, true, false, []string{"tags", "delete_message"}, "0"},
		{"failed, still there", errAWS, false, false, []string{"tags", "head", "tags", "delete_object", "delete_message"}, "0"},
		{"changed, then gone", objstore.ErrChanged, false, true, []string{"tags", "dlq", "delete_message"}, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, func(e *env) {
				e.cfg.Objects = &unclearDelete{fakeObjects: e.obj, err: tc.err, takes: tc.takes}
			})
			body := note{}.body(t)
			e.handle(body)
			first := len(e.rec.list())
			if tc.vanish {
				e.obj.mu.Lock()
				e.obj.missing = true
				e.obj.mu.Unlock()
			}
			e.handle(body)
			if got := e.rec.list()[first:]; !slices.Equal(got, tc.ops) {
				t.Errorf("second attempt did %v, want %v", got, tc.ops)
			}
			e.wantMetric("seslmtp_objects_missing_total", tc.missing)
		})
	}
}

func TestAWSErrorsAreTemporary(t *testing.T) {
	t.Parallel()
	body := note{}.body(t)
	for _, tc := range []struct {
		op  string
		ops []string
	}{
		{"tags", []string{"tags", "release"}},
		{"get", []string{"tags", "get", "release"}},
		{"put_tags", []string{"tags", "get", "deliver", "tags", "put_tags", "release"}},
	} {
		t.Run(tc.op, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.obj.fail(tc.op, errAWS)
			s := e.handle(body)
			e.wantOps(tc.ops...)
			if len(s.dlq()) != 0 {
				t.Error("DLQ send on a temporary failure")
			}
			e.wantMetric(`seslmtp_messages_finished_total{outcome="retry"}`, "1")
		})
	}
	t.Run("second tag read", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.fail("tags", nil, errAWS)
		e.handle(body)
		e.wantOps("tags", "get", "deliver", "tags", "release")
		e.wantMetric("seslmtp_recording_failed_total", "1")
	})
	t.Run("head", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.tags = deliveredTags(t, body, 1, nil, 0)
		e.obj.fail("head", errAWS)
		e.handle(body)
		e.wantOps("tags", "head", "release")
		e.wantMetric("seslmtp_recording_failed_total", "0")
	})
}

func TestSettleFailures(t *testing.T) {
	t.Parallel()
	t.Run("DLQ send fails: release, no delete", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		s := &fakeSettler{rec: e.rec}
		s.fail("dlq", errAWS)
		e.b.Handle(t.Context(), Message{ID: testSQSID, Body: "{", Settle: s})
		e.wantOps("dlq", "release")
	})
	t.Run("release fails", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.obj.fail("tags", errAWS)
		s := &fakeSettler{rec: e.rec}
		s.fail("release", errAWS)
		e.b.Handle(t.Context(), Message{ID: testSQSID, Body: note{}.body(t), Settle: s})
		e.wantMetric(`seslmtp_aws_errors_total{op="ChangeMessageVisibility",class="other"}`, "1")
	})
	t.Run("delete after completion fails", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		s := &fakeSettler{rec: e.rec}
		s.fail("delete_message", errAWS)
		e.b.Handle(t.Context(), Message{ID: testSQSID, Body: note{}.body(t), Settle: s})
		e.wantMetric(`seslmtp_messages_finished_total{outcome="completed"}`, "0")
		e.wantMetric(`seslmtp_messages_finished_total{outcome="retry"}`, "1")
	})
}

// TestCase29And36AbortBeforeDot covers §9 cases 29 and 36: the handler's context ends during the
// delivery, so nothing is committed, tagged or deleted; the message is released on a detached context.
func TestCase29And36AbortBeforeDot(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.lm.block, e.lm.started = make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancelCause(t.Context())
	go func() {
		<-e.lm.started
		cancel(queue.ErrLost)
	}()
	s := e.handleCtx(ctx, note{}.body(t), testSQSID)
	e.wantOps("tags", "get", "deliver", "release")
	if len(s.dlq()) != 0 || e.obj.missing {
		t.Error("settled as final")
	}
	if p := e.readTags(note{}.body(t), 1); p.Delivered.Count() != 0 {
		t.Error("tagged")
	}
}

// TestRecordingSurvivesCancellation covers §3.6 step 2: after the ".", the results are recorded even
// though the handler's context has ended.
func TestRecordingSurvivesCancellation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx, cancel := context.WithCancel(t.Context())
	e.obj.onTags = func() {
		if len(e.lm.messages()) > 0 {
			cancel()
		}
	}
	e.handleCtx(ctx, note{}.body(t), testSQSID)
	e.wantOps("tags", "get", "deliver", "tags", "put_tags", "delete_object", "delete_message")
}

func TestLMTPFailureLogged(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(e *env) { e.cfg.LMTP = errLMTP{} })
	e.handle(note{}.body(t))
	e.wantOps("tags", "get", "release")
	e.wantMetric(`seslmtp_lmtp_failures_total{stage="connect",reason="tls_policy"}`, "1")
}

type errLMTP struct{}

func (errLMTP) Deliver(_ context.Context, m lmtp.Message) lmtp.Delivery {
	r := lmtp.Result{Reason: lmtp.ReasonTLSPolicy, Stage: lmtp.StageConnect}
	d := lmtp.Delivery{Recipients: make([]lmtp.Result, len(m.Recipients)), Err: &lmtp.Error{Result: r}}
	for i := range d.Recipients {
		d.Recipients[i] = r
	}
	return d
}

func TestMeasuredSizeAndTraceHeader(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(e *env) { e.cfg.TraceHeader = true })
	e.lm.measured = 999
	e.lm.results = []lmtp.Result{{Reason: lmtp.ReasonSizeOverflow, Stage: lmtp.StageBody}}
	e.handle(note{}.body(t))
	e.lm.measured, e.lm.results = 0, nil
	e.handle(note{}.body(t))
	got := e.lm.messages()
	if got[1].BodySize != 999 || got[1].TraceID != testID {
		t.Errorf("second attempt declared %d, trace %q", got[1].BodySize, got[1].TraceID)
	}
}

// TestCase35PerObjectLock covers §9 case 35: two workers with SNS duplicates of one message are serialised,
// and the second finds the tags.
func TestCase35PerObjectLock(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(e *env) { e.cfg.Completion = config.Retain })
	e.lm.block, e.lm.started = make(chan struct{}), make(chan struct{}, 2)
	body := note{}.body(t)
	var wg sync.WaitGroup
	for _, id := range []string{"dup-1", "dup-2"} {
		wg.Go(func() { e.handleCtx(t.Context(), body, id) })
	}
	<-e.lm.started
	select {
	case <-e.lm.started:
		t.Fatal("two deliveries of one object at once")
	case <-time.After(100 * time.Millisecond):
	}
	close(e.lm.block)
	wg.Wait()
	if n := len(e.lm.messages()); n != 1 {
		t.Errorf("%d deliveries", n)
	}
	if len(e.b.locks.held) != 0 {
		t.Error("lock entries left behind")
	}
}

func TestArrivalMetrics(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := &fakeSettler{rec: e.rec}
	e.b.Handle(t.Context(), Message{
		ID: testSQSID, Body: "{", ReceiveCount: 3, Settle: s,
		SentAt: e.now.Add(time.Minute), RedriveBy: e.now.Add(-time.Hour),
	})
	e.wantMetric("seslmtp_redrive_deadline_passed_total", "1")
	e.wantMetric(`seslmtp_sqs_message_age_seconds_bucket{le="1"}`, "1") // §9 case 44: clamped to 0
	e.wantMetric("seslmtp_sqs_receive_count_sum", "3")
	if !strings.Contains(e.logs.String(), "negative message age") {
		t.Error("no clock-skew hint")
	}
}

func TestNewAndFromQueue(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	bad := e.cfg
	bad.LRUSize = 0
	if _, err := New(bad); !errors.Is(err, ErrConfig) {
		t.Errorf("New = %v", err)
	}
	bad = e.cfg
	bad.RedriveWindow = 0
	if _, err := New(bad); !errors.Is(err, ErrConfig) {
		t.Errorf("New without a redrive window = %v", err)
	}
	ok := e.cfg
	ok.Now = nil
	if b, err := New(ok); err != nil || b.now == nil {
		t.Errorf("New = %v", err)
	}
	q := &queue.Message{ID: "i", Body: "b", ReceiveCount: 2, SentAt: e.now, RedriveBy: e.now}
	m := FromQueue(q)
	if m.ID != "i" || m.Body != "b" || m.ReceiveCount != 2 || !m.SentAt.Equal(e.now) || m.Settle != Settler(q) {
		t.Errorf("FromQueue = %+v", m)
	}
}

// TestOrdering is the invariant-2 test: across every scenario above, recorded through one log of calls,
// a delivery is tagged before any DLQ send, object deletion or SQS deletion, and the DLQ send comes before
// the SQS deletion.
func TestOrdering(t *testing.T) {
	t.Parallel()
	results := [][]lmtp.Result{
		nil,
		{{Outcome: lmtp.Delivered}, perm(lmtp.ReasonRcptRejected, 550)},
		{{Outcome: lmtp.Delivered}, temp(lmtp.ReasonTempReply, 451)},
		{perm(lmtp.ReasonRejected, 554), perm(lmtp.ReasonRejected, 554)},
	}
	for _, r := range results {
		for _, failOp := range []string{"", "tags", "put_tags", "delete_object"} {
			e := newEnv(t)
			e.lm.results = r
			if failOp != "" {
				e.obj.fail(failOp, nil, errAWS) // the second call fails: after delivery
			}
			e.handle(note{rcpts: []string{"alice@example.com", "bob@example.com"}}.body(t))
			checkOrder(t, e.rec.list(), r == nil || r[0].Outcome == lmtp.Delivered)
		}
	}
}

func checkOrder(t *testing.T, ops []string, delivered bool) {
	t.Helper()
	pos := func(op string) int { return slices.Index(ops, op) }
	deliver, put := pos("deliver"), pos("put_tags")
	for _, after := range []string{"dlq", "delete_object", "delete_message"} {
		if delivered && deliver >= 0 && pos(after) >= 0 && pos(after) > deliver && (put < 0 || put > pos(after)) {
			t.Errorf("%s before the tag write: %v", after, ops)
		}
	}
	if d, m := pos("dlq"), pos("delete_message"); d >= 0 && m >= 0 && m < d {
		t.Errorf("delete before DLQ: %v", ops)
	}
	if pos("release") >= 0 && (pos("delete_message") >= 0 || pos("dlq") >= 0) {
		t.Errorf("released and settled: %v", ops)
	}
}

func TestAWSLog(t *testing.T) {
	t.Parallel()
	for c, loud := range map[awsclient.Class]bool{
		awsclient.ClassClockSkew: true, awsclient.ClassAuth: true, awsclient.ClassTLSPolicy: true,
		awsclient.ClassThrottle: false, awsclient.ClassServer: false, awsclient.ClassNetwork: false,
	} {
		msg, got := awsLog(c)
		if got != loud || (c == awsclient.ClassClockSkew) != strings.Contains(string(msg), "NTP") {
			t.Errorf("%v: %q, loud %v", c, msg, got)
		}
	}
}

// TestAWSErrorClasses checks the class label: a credential failure is auth, and a deadline error once the
// handler's context has ended is a cancellation, not a network failure.
func TestAWSErrorClasses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.obj.fail("tags", &awsclient.CredentialError{Err: errAWS})
	e.handle(note{}.body(t))
	e.wantMetric(`seslmtp_aws_errors_total{op="GetObjectTagging",class="auth"}`, "1")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	e.obj.fail("tags", context.DeadlineExceeded)
	e.handleCtx(ctx, note{}.body(t), testSQSID)
	e.wantMetric(`seslmtp_aws_errors_total{op="GetObjectTagging",class="canceled"}`, "1")
}

// TestObjectReplacedBeforeCompletion is design §3.7's If-Match rule: an object replaced at the same key after
// the first tag read is never completed on the strength of that read.
func TestObjectReplacedBeforeCompletion(t *testing.T) {
	t.Parallel()
	body := note{rcpts: []string{"alice@example.com", "bob@example.com"}}.body(t)
	for _, tc := range []struct {
		name   string
		c      config.Completion
		tagged []int
		ops    []string
	}{
		// A duplicate: every index tagged, so HeadObject gives the new object's ETag.
		{"duplicate, delete", config.Delete, []int{0, 1}, []string{"tags", "head", "tags", "release"}},
		{"duplicate, retain", config.Retain, []int{0, 1}, []string{"tags", "tags", "release"}},
		// One index tagged: the other is delivered, but nothing is written to the replaced object.
		{"partial, delete", config.Delete, []int{0}, []string{"tags", "get", "deliver", "tags", "release"}},
		{"partial, retain", config.Retain, []int{0}, []string{"tags", "get", "deliver", "tags", "release"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, func(e *env) { e.cfg.Completion = tc.c })
			e.obj.tags = deliveredTags(t, body, 2, nil, tc.tagged...)
			e.obj.afterTags = func(f *fakeObjects) { f.tags, f.etag = nil, `"replaced"` }
			s := e.handle(body)
			e.wantOps(tc.ops...)
			if e.obj.missing || len(s.dlq()) != 0 {
				t.Errorf("replaced object deleted %v, DLQ %v", e.obj.missing, s.dlq())
			}
			if p := e.readTags(body, 2); p.Retained {
				t.Error("replaced object marked delivered")
			}
		})
	}
}

// TestCapacityOnlyWhenWriting checks that a full tag set doesn't pre-empt outcomes that write no tag
// (design §3.2 step 3, §3.8).
func TestCapacityOnlyWhenWriting(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.obj.tags = foreign(10)
	s := e.handle(note{rcpts: []string{"a..b@example.com"}}.body(t))
	wantDLQ(t, s, "bad_recipient", 0)

	e2 := newEnv(t, func(e *env) { e.cfg.Virus = config.Drop })
	e2.obj.tags = foreign(10)
	e2.handle(note{virus: "FAIL"}.body(t))
	e2.wantOps("tags", "head", "tags", "delete_object", "delete_message")

	e3 := newEnv(t, func(e *env) { e.cfg.Virus, e.cfg.Completion = config.Drop, config.Retain })
	e3.obj.tags = foreign(10)
	s = e3.handle(note{virus: "FAIL"}.body(t))
	wantDLQ(t, s, "tag_capacity")
}
