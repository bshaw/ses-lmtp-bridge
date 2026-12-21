// SPDX-License-Identifier: MIT

package sesnotify

import (
	"encoding/json/v2"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
)

func FuzzParse(f *testing.F) {
	for _, name := range []string{"raw.json", "envelope.json", "subscription.json"} {
		b, err := fs.ReadFile(os.DirFS("testdata"), name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(b))
	}
	f.Add(`{"Type":"Notification","Message":"{}"}`)
	f.Add(`{"notificationType":"Received","receipt":{"action":{"type":"S3"}}}`)
	f.Add(`{"notificationType":"Received","notificationType":"Received"}`)
	f.Add(`{"Type":"Notification","Message":"{\"notificationType\":\"Received\",\"x\":\"\\ud800\"}"}`)
	f.Add(`{"notificationType":"Received","mail":{"source":"<>","messageId":"a"},"receipt":{"recipients":` +
		`["a@example.com"],"action":{"type":"S3","topicArn":"t","bucketName":"abc","objectKey":"a",` +
		`"objectKeyPrefix":"mail/"}}}`)
	f.Add(`{"notificationType":"Received","mail":{"source":"<>","messageId":"a"},"receipt":{"recipients":` +
		`["a@example.com","b\ue000@example.com"],"action":{"type":"S3","topicArn":"t","bucketName":"abc",` +
		`"objectKey":"a"}}}`)
	f.Add(`{"notificationType":"Received","mail":{"messageId":"AMAZON_SES_SETUP_NOTIFICATION"},"receipt":{` +
		`"action":{"type":"S3","topicArn":"` + fixtureTopic + `","bucketName":"example-inbound-mail",` +
		`"objectKey":"mail/AMAZON_SES_SETUP_NOTIFICATION"}}}`)
	prefix := "mail/"
	strict := Filter{Bucket: "example-inbound-mail", TopicARN: fixtureTopic, KeyPrefix: prefix}
	f.Fuzz(func(t *testing.T, body string) {
		var accepted [2]bool
		for i, flt := range []Filter{{}, strict} {
			m, err := Parse(body, flt)
			if err != nil {
				checkError(t, err, m)
				continue
			}
			accepted[i] = true
			if m.Kind == KindNotification {
				checkNotification(t, m.Notification, flt)
			} else if m.Kind != KindSubscription && m.Kind != KindSetup || m.Notification.Recipients != nil {
				t.Fatalf("bad kind %d", m.Kind)
			}
		}
		// The allowlists only narrow what is accepted.
		if accepted[1] && !accepted[0] {
			t.Fatal("accepted under the allowlists but not without them")
		}
		checkShapeParity(t, body, strict)
	})
}

// checkShapeParity checks that a raw notification parses the same inside an SNS envelope. It applies only to
// bodies that don't use the envelope's own member names, which only the raw shape would see.
func checkShapeParity(t *testing.T, body string, strict Filter) {
	t.Helper()
	if !utf8.ValidString(body) {
		return
	}
	var top map[string]any
	if json.Unmarshal([]byte(body), &top) == nil {
		for _, k := range []string{"Type", "Message", "TopicArn"} {
			if _, ok := top[k]; ok {
				return
			}
		}
	}
	wrapped, err := json.Marshal(map[string]any{"Type": "Notification", "TopicArn": fixtureTopic, "Message": body})
	if err != nil || len(wrapped) > MaxBodyBytes {
		return
	}
	for _, flt := range []Filter{{}, strict} {
		m, err := Parse(body, flt)
		em, eerr := Parse(string(wrapped), flt)
		if reasonOf(err) != reasonOf(eerr) || idOf(err) != idOf(eerr) {
			t.Fatalf("raw: %v; envelope: %v", err, eerr)
		}
		if err == nil && (m.Kind != em.Kind || !sameNotification(m.Notification, em.Notification)) {
			t.Fatal("raw and envelope shapes parse differently")
		}
	}
}

// addressErrors are the input-free errors of package address, the only ones an *Error may wrap.
var addressErrors = []error{
	address.ErrEmpty, address.ErrTooLong, address.ErrInvalidUTF8, address.ErrForbidden, address.ErrNoAt,
	address.ErrLocalPart, address.ErrDomain,
}

func checkError(t *testing.T, err error, m Message) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Reason.String() == "unknown" || m.Kind != 0 {
		t.Fatalf("error %v with kind %d", err, m.Kind)
	}
	if e.SESMessageID != "" && !validMessageID(e.SESMessageID) {
		t.Fatal("error carries an invalid message ID")
	}
	// Identity, not errors.Is: a wrapper that adds input around an address error must fail.
	if inner := errors.Unwrap(err); inner != nil {
		if !slices.Contains(addressErrors, inner) || e.Reason != ReasonBadNotification {
			t.Fatalf("error wraps %v", inner)
		}
	}
}

func checkNotification(t *testing.T, n Notification, flt Filter) {
	t.Helper()
	if !validMessageID(n.SESMessageID) || !strings.HasSuffix(n.Key, n.SESMessageID) ||
		len(n.Key) > maxObjectKeyLen || !validBucket(n.Bucket) || n.TopicARN == "" ||
		len(n.TopicARN) > maxTopicARNLen || !utf8.ValidString(n.Key) {
		t.Fatal("accepted invalid location")
	}
	checkPrintable(t, n)
	checkAddresses(t, n)
	if flt.KeyPrefix != "" && n.Key != flt.KeyPrefix+n.SESMessageID {
		t.Fatal("key outside the configured prefix")
	}
	if (flt.Bucket != "" && n.Bucket != flt.Bucket) || (flt.TopicARN != "" && n.TopicARN != flt.TopicARN) {
		t.Fatal("accepted a filtered location")
	}
}

// checkPrintable checks, independently of the parser's own helpers, that the key and topic hold no controls.
func checkPrintable(t *testing.T, n Notification) {
	t.Helper()
	for _, r := range n.Key {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			t.Fatal("accepted a control character in the key")
		}
	}
	for _, c := range []byte(n.TopicARN) {
		if c <= 0x20 || c >= 0x7f {
			t.Fatal("accepted a non-printable topic")
		}
	}
}

func checkAddresses(t *testing.T, n Notification) {
	t.Helper()
	if len(n.Recipients) == 0 || len(n.Recipients) > MaxRecipients || !n.Sender.IsValid() {
		t.Fatal("accepted invalid addresses")
	}
	for _, r := range n.Recipients {
		if r.err == nil && (!r.addr.IsValid() || r.addr.IsNull()) {
			t.Fatal("accepted invalid recipient")
		}
		// A failed recipient carries only a recipient-check error, never a forged-notification one, and no Address.
		if r.err != nil && (r.addr.IsValid() || !slices.Contains(recipientErrors, r.err)) {
			t.Fatalf("recipient error %v", r.err)
		}
	}
	if len(n.Digest()) != 8 {
		t.Fatal("bad digest")
	}
}

var recipientErrors = []error{
	address.ErrNoAt, address.ErrLocalPart, address.ErrDomain, address.ErrTooLong, address.ErrCodePoint,
}
