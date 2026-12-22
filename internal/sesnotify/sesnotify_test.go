// SPDX-License-Identifier: MIT

package sesnotify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
)

const fixtureID = "d6iitobk75ur44p8kdnnp7g2n800"

// fixtureReceived is the fixtures' mail.timestamp.
var fixtureReceived = time.Date(2026, 12, 13, 9, 15, 2, 104e6, time.UTC)

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := fs.ReadFile(os.DirFS("testdata"), name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// mutate returns testdata/raw.json with each edit applied. An edit maps a dotted path to a value; the
// value del removes the member.
func mutate(t *testing.T, edits map[string]any) string {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal([]byte(readFixture(t, "raw.json")), &root); err != nil {
		t.Fatal(err)
	}
	for path, v := range edits {
		parts := strings.Split(path, ".")
		m := root
		for _, p := range parts[:len(parts)-1] {
			next, ok := m[p].(map[string]any)
			if !ok {
				t.Fatalf("no object at %q", p)
			}
			m = next
		}
		if v == del {
			delete(m, parts[len(parts)-1])
		} else {
			m[parts[len(parts)-1]] = v
		}
	}
	b, err := json.Marshal(root, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type deleteMarker struct{}

var del any = deleteMarker{}

// wrap puts a notification in an SNS envelope.
func wrap(t *testing.T, notification string, topic string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"Type": "Notification", "TopicArn": topic, "Message": notification})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const fixtureTopic = "arn:aws:sns:eu-west-1:111122223333:ses-inbound"

// parseBoth parses a raw notification and the same notification inside an SNS envelope for fixtureTopic, checks
// that both shapes give the same outcome, and returns the raw one.
func parseBoth(t *testing.T, raw string, f Filter) (Message, error) {
	t.Helper()
	m, err := Parse(raw, f)
	em, eerr := Parse(wrap(t, raw, fixtureTopic), f)
	if reasonOf(err) != reasonOf(eerr) || idOf(err) != idOf(eerr) {
		t.Fatalf("raw: %v (%q); envelope: %v (%q)", err, idOf(err), eerr, idOf(eerr))
	}
	if err == nil && (m.Kind != em.Kind || !sameNotification(m.Notification, em.Notification)) {
		t.Fatal("raw and envelope shapes parse differently")
	}
	return m, err
}

func idOf(err error) string {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.SESMessageID
	}
	return ""
}

func reasonOf(err error) Reason {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Reason
	}
	return 0
}

func sameAddress(a, b address.Address) bool {
	return a.IsValid() == b.IsValid() && (!a.IsValid() || a.IsNull() == b.IsNull() && a.SameWire(b))
}

func sameNotification(a, b Notification) bool {
	if a.SESMessageID != b.SESMessageID || a.Bucket != b.Bucket || a.Key != b.Key || a.TopicARN != b.TopicARN ||
		a.Spam != b.Spam || a.Virus != b.Virus || !a.Received.Equal(b.Received) || !sameAddress(a.Sender, b.Sender) ||
		len(a.Recipients) != len(b.Recipients) {
		return false
	}
	for i := range a.Recipients {
		ra, rb := a.Recipients[i], b.Recipients[i]
		if !errors.Is(ra.err, rb.err) || !sameAddress(ra.addr, rb.addr) {
			return false
		}
	}
	return sameDigest(a, b)
}

// sameDigest allows for the zero Notification of the other kinds, on which Digest panics.
func sameDigest(a, b Notification) bool {
	if a.digest == nil || b.digest == nil {
		return a.digest == nil && b.digest == nil
	}
	return a.Digest() == b.Digest()
}

// is reports whether a is the address s.
func is(t *testing.T, a address.Address, s string) bool {
	t.Helper()
	b, err := address.ParseReversePath(s)
	if err != nil {
		t.Fatal(err)
	}
	return a.IsValid() && !a.IsNull() && a.SameWire(b)
}

// Edge case 20 (design §9): both SNS shapes parse to the same notification.
func TestParseFixtures(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"raw.json", "envelope.json"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m, err := Parse(readFixture(t, name), Filter{})
			if err != nil {
				t.Fatal(err)
			}
			if m.Kind != KindNotification {
				t.Fatalf("kind = %v", m.Kind)
			}
			checkFixture(t, m.Notification)
		})
	}
}

func checkFixture(t *testing.T, n Notification) {
	t.Helper()
	if n.SESMessageID != fixtureID || n.Bucket != "example-inbound-mail" || n.Key != fixtureID ||
		n.TopicARN != "arn:aws:sns:eu-west-1:111122223333:ses-inbound" {
		t.Errorf("fields = %q %q %q %q", n.SESMessageID, n.Bucket, n.Key, n.TopicARN)
	}
	if n.Spam != VerdictPass || n.Virus != VerdictPass {
		t.Errorf("verdicts = %v %v", n.Spam, n.Virus)
	}
	if !n.Received.Equal(fixtureReceived) {
		t.Errorf("Received = %v", n.Received)
	}
	if !is(t, n.Sender, "sender@example.net") {
		t.Error("sender mismatch")
	}
	if len(n.Recipients) != 2 || !is(t, n.Recipients[0].addr, "alice@example.com") ||
		!is(t, n.Recipients[1].addr, "bob+lists@example.com") ||
		n.Recipients[0].err != nil || n.Recipients[1].err != nil {
		t.Error("recipients mismatch")
	}
}

// Edge case 21 (design §9): SNS confirmations are classified, never followed.
func TestParseSubscription(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		readFixture(t, "subscription.json"),
		`{"Type":"UnsubscribeConfirmation","SubscribeURL":"https://sns.example.com/"}`,
		// A confirmation for another topic is still only deleted.
		`{"Type":"SubscriptionConfirmation","TopicArn":"arn:aws:sns:eu-west-1:111122223333:other"}`,
	} {
		m, err := Parse(body, Filter{TopicARN: "arn:aws:sns:eu-west-1:111122223333:ses-inbound"})
		if err != nil || m.Kind != KindSubscription || m.Notification.Recipients != nil {
			t.Errorf("Parse = %v, %v", m.Kind, err)
		}
	}
}

// Edge case 56 (design §9): SES's notification for its setup object is recognised only when everything else about
// it is as expected; any other message keeps its DLQ reason.
func TestParseSetup(t *testing.T) {
	t.Parallel()
	const setup = "AMAZON_SES_SETUP_NOTIFICATION"
	strict := Filter{Bucket: "example-inbound-mail", TopicARN: fixtureTopic, KeyPrefix: "mail/"}
	tests := []struct {
		name   string
		edits  map[string]any
		filter Filter
		reason Reason // 0 means recognised
	}{
		{
			name: "as SES sends it", filter: strict, // seen on a real deployment
			edits: map[string]any{"receipt.action.objectKey": "mail/" + setup, "receipt.action.objectKeyPrefix": "mail/"},
		},
		{name: "prefixed key", edits: map[string]any{"receipt.action.objectKey": "mail/" + setup}, filter: strict},
		{name: "no allowlists", edits: map[string]any{"receipt.action.objectKey": "mail/" + setup}},
		{name: "bare key", filter: strict},
		{name: "prefix field", edits: map[string]any{"receipt.action.objectKeyPrefix": "mail/"}, filter: strict},
		{name: "no mail fields", edits: map[string]any{"mail": map[string]any{}, "receipt.recipients": del}, filter: strict},
		{
			name: "valid message ID", edits: map[string]any{"mail.messageId": fixtureID},
			reason: ReasonBadNotification,
		},
		{
			name: "real object key", edits: map[string]any{"receipt.action.objectKey": "mail/" + fixtureID},
			reason: ReasonBadNotification,
		},
		{
			name: "name with a suffix", edits: map[string]any{"receipt.action.objectKey": "mail/" + setup + "2"},
			reason: ReasonBadNotification,
		},
		{
			name: "lower case", edits: map[string]any{"receipt.action.objectKey": strings.ToLower(setup)},
			reason: ReasonBadNotification,
		},
		{
			name: "other prefix", edits: map[string]any{"receipt.action.objectKey": "other/" + setup},
			filter: strict, reason: ReasonBadNotification,
		},
		{
			name: "other bucket", edits: map[string]any{"receipt.action.bucketName": "example-other"},
			filter: strict, reason: ReasonBadNotification,
		},
		{
			name: "other topic", edits: map[string]any{"receipt.action.topicArn": fixtureTopic + "2"},
			filter: strict, reason: ReasonBadNotification,
		},
		{
			name: "other notification type", edits: map[string]any{"notificationType": "Bounce"},
			reason: ReasonUnsupportedNotification,
		},
		{name: "no notification type", edits: map[string]any{"notificationType": del}, reason: ReasonBadNotification},
		{
			name: "other action", edits: map[string]any{"receipt.action.type": "Lambda"},
			reason: ReasonUnsupportedNotification,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			raw := setupBody(t, tt.edits)
			m, err := Parse(raw, tt.filter)
			_, eerr := Parse(wrap(t, raw, fixtureTopic), tt.filter)
			if reasonOf(err) != tt.reason || reasonOf(eerr) != tt.reason {
				t.Fatalf("raw: %v; envelope: %v; want reason %v", err, eerr, tt.reason)
			}
			if tt.reason == 0 && (err != nil || m.Kind != KindSetup || m.Notification.digest != nil) {
				t.Errorf("Parse = kind %v, %v", m.Kind, err)
			}
		})
	}
	// The envelope's own topic is checked too.
	_, err := Parse(wrap(t, setupBody(t, nil), fixtureTopic+"2"), strict)
	if reasonOf(err) != ReasonUnsupportedNotification {
		t.Errorf("another envelope topic: %v", err)
	}
}

// setupBody is a setup notification with a bare key, with edits applied.
func setupBody(t *testing.T, edits map[string]any) string {
	t.Helper()
	all := map[string]any{
		"mail.messageId":           "AMAZON_SES_SETUP_NOTIFICATION",
		"receipt.action.objectKey": "AMAZON_SES_SETUP_NOTIFICATION",
	}
	if _, ok := edits["mail"]; ok {
		delete(all, "mail.messageId")
	}
	maps.Copy(all, edits)
	return mutate(t, all)
}

func TestParseSender(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		source any
		null   bool
		wire   string
	}{
		// Edge case 12 (design §9): the null sender.
		{name: "empty", source: "", null: true},
		{name: "brackets", source: "<>", null: true},
		{name: "address literal", source: "bounce@[192.0.2.1]", wire: "bounce@[192.0.2.1]"},
		{name: "srs", source: "SRS0=abcd=XY=example.net=user@example.com", wire: "SRS0=abcd=XY=example.net=user@example.com"},
		// Recipients reject these code points; senders keep them (design §5.3).
		{name: "private use", source: "a\ue000@example.net", wire: "a\ue000@example.net"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m, err := parseBoth(t, mutate(t, map[string]any{"mail.source": tt.source}), Filter{})
			if err != nil {
				t.Fatal(err)
			}
			s := m.Notification.Sender
			if s.IsNull() != tt.null || (!tt.null && !is(t, s, tt.wire)) {
				t.Errorf("sender: null=%v", s.IsNull())
			}
		})
	}
}

// mail.timestamp only sets the DLQ deadline (design §3.10), so a value the bridge can't read is the zero time,
// never a failure.
func TestParseTimestamp(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		v    any
		want time.Time
	}{
		{name: "offset", v: "2026-12-13T10:15:02+01:00", want: time.Date(2026, 12, 13, 9, 15, 2, 0, time.UTC)},
		{name: "missing", v: del},
		{name: "null", v: nil},
		{name: "number", v: 1765617302104},
		{name: "object", v: map[string]any{"t": "2026-12-13T09:15:02Z"}},
		{name: "empty", v: ""},
		{name: "no zone", v: "2026-12-13T09:15:02"},
		{name: "space", v: "2026-12-13 09:15:02Z"},
		{name: "words", v: "yesterday"},
		{name: "before year 1", v: "0000-01-01T00:00:00+14:00"},
		{name: "year 1", v: "0001-01-01T00:00:00Z", want: time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m, err := parseBoth(t, mutate(t, map[string]any{"mail.timestamp": tt.v}), Filter{})
			if err != nil {
				t.Fatal(err)
			}
			if got := m.Notification.Received; !got.Equal(tt.want) || got.IsZero() != tt.want.IsZero() {
				t.Errorf("Received = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseProcessingTime(t *testing.T) {
	t.Parallel()
	for _, v := range []any{"406", 406, 406.5, nil, del} {
		if _, err := Parse(mutate(t, map[string]any{"receipt.processingTimeMillis": v}), Filter{}); err != nil {
			t.Errorf("processingTimeMillis %v: %v", v, err)
		}
	}
}

func TestParseVerdicts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   any
		want Verdict
	}{
		{map[string]any{"status": "PASS"}, VerdictPass},
		{map[string]any{"status": "FAIL"}, VerdictFail},
		{map[string]any{"status": "GRAY"}, VerdictGray},
		{map[string]any{"status": "PROCESSING_FAILED"}, VerdictProcessingFailed},
		{map[string]any{"status": "DISABLED"}, VerdictOther},
		{map[string]any{"status": "fail"}, VerdictOther},
		{map[string]any{}, VerdictMissing},
		{nil, VerdictMissing},
		{del, VerdictMissing},
	}
	for _, tt := range tests {
		m, err := parseBoth(t, mutate(t, map[string]any{"receipt.spamVerdict": tt.in, "receipt.virusVerdict": tt.in}), Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if m.Notification.Spam != tt.want || m.Notification.Virus != tt.want {
			t.Errorf("%v: got %v %v, want %v", tt.in, m.Notification.Spam, m.Notification.Virus, tt.want)
		}
	}
	// Each verdict comes from its own member.
	for _, tt := range []struct{ spam, virus Verdict }{{VerdictFail, VerdictPass}, {VerdictPass, VerdictFail}} {
		status := func(v Verdict) any { return map[string]any{"status": strings.ToUpper(v.String())} }
		m, err := parseBoth(t, mutate(t, map[string]any{
			"receipt.spamVerdict": status(tt.spam), "receipt.virusVerdict": status(tt.virus),
		}), Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if m.Notification.Spam != tt.spam || m.Notification.Virus != tt.virus {
			t.Errorf("got spam %v virus %v, want %v %v", m.Notification.Spam, m.Notification.Virus, tt.spam, tt.virus)
		}
	}
}

func TestParseObjectKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		key    string
		prefix any
		want   string
		out    string
		reason Reason
	}{
		{name: "bare", key: fixtureID, prefix: del, out: fixtureID},
		{name: "prefixed", key: "mail/" + fixtureID, prefix: del, out: "mail/" + fixtureID},
		{name: "bare with prefix field", key: fixtureID, prefix: "mail/", out: "mail/" + fixtureID},
		{name: "prefixed with prefix field", key: "mail/" + fixtureID, prefix: "mail/", out: "mail/" + fixtureID},
		{ // Seen on a real deployment.
			name: "as SES sends it", key: "mail/" + fixtureID, prefix: "mail/", want: "mail/",
			out: "mail/" + fixtureID,
		},
		{name: "null prefix field", key: fixtureID, prefix: nil, out: fixtureID},
		{name: "bare takes configured prefix", key: fixtureID, prefix: del, want: "mail/", out: "mail/" + fixtureID},
		{name: "prefixed matches configured", key: "mail/" + fixtureID, prefix: del, want: "mail/", out: "mail/" + fixtureID},
		{name: "configured empty prefix", key: fixtureID, prefix: del, want: "", out: fixtureID},
		{
			name: "prefix field matches configured", key: fixtureID, prefix: "mail/", want: "mail/",
			out: "mail/" + fixtureID,
		},
		// Edge case 40 (design §9): an unexpected prefix.
		{name: "other prefix", key: "other/" + fixtureID, prefix: del, want: "mail/", reason: ReasonUnsupportedNotification},
		{name: "empty configured prefix checks nothing", key: "mail/" + fixtureID, prefix: del, want: "", out: "mail/" + fixtureID},
		{name: "prefix field differs from configured", key: fixtureID, prefix: "other/", want: "mail/", reason: ReasonUnsupportedNotification},
		// Edge case 48 (design §9): a key that doesn't name the message, or contradicts objectKeyPrefix.
		{name: "not the message", key: "mail/other", prefix: del, reason: ReasonBadNotification},
		{name: "fields disagree", key: "mail/" + fixtureID, prefix: "other/", reason: ReasonBadNotification},
		// An empty objectKeyPrefix says the rule has no prefix.
		{name: "prefixed with empty prefix field", key: "mail/" + fixtureID, prefix: "", reason: ReasonBadNotification},
		{name: "bare with empty prefix field", key: fixtureID, prefix: "", out: fixtureID},
		{name: "empty prefix field overrides configured", key: fixtureID, prefix: "", want: "mail/", reason: ReasonUnsupportedNotification},
		{name: "control in prefix", key: "a\nb/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "C1 in prefix", key: "a\u0085b/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "backslash", key: "mail\\..\\" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "dot-dot segment", key: "../" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "inner dot-dot segment", key: "mail/../" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "dot segment", key: "./" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "empty segment", key: "mail//" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "leading slash", key: "/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "dot-dot from configured prefix", key: fixtureID, prefix: del, want: "../", reason: ReasonBadNotification},
		{name: "dots inside a segment", key: "a..b/.x/" + fixtureID, prefix: del, out: "a..b/.x/" + fixtureID},
		{name: "bidi override", key: "a\u202eb/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "zero-width space", key: "a\u200bb/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "line separator", key: "a\u2028b/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "paragraph separator", key: "a\u2029b/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "DEL in prefix", key: "a\x7fb/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "too long", key: strings.Repeat("p", maxObjectKeyLen-len(fixtureID)+1) + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "longest", key: strings.Repeat("p", maxObjectKeyLen-len(fixtureID)) + fixtureID, prefix: del, out: strings.Repeat("p", maxObjectKeyLen-len(fixtureID)) + fixtureID},
		{name: "non-ASCII prefix", key: "pr\u00e9fixe/" + fixtureID, prefix: del, out: "pr\u00e9fixe/" + fixtureID},
		// The control boundaries: space and U+00A0 are allowed, U+001F and U+009F aren't.
		{name: "space in prefix", key: "a b/" + fixtureID, prefix: del, out: "a b/" + fixtureID},
		{name: "NBSP in prefix", key: "a\u00a0b/" + fixtureID, prefix: del, out: "a\u00a0b/" + fixtureID},
		{name: "US in prefix", key: "a\x1fb/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		{name: "last C1 in prefix", key: "a\u009fb/" + fixtureID, prefix: del, reason: ReasonBadNotification},
		// The checks apply to the key the bridge will use, wherever its prefix came from.
		{name: "control in prefix field", key: fixtureID, prefix: "a\nb/", reason: ReasonBadNotification},
		{name: "control in configured prefix", key: fixtureID, prefix: del, want: "a\nb/", reason: ReasonBadNotification},
		{
			name: "prefix field too long", key: fixtureID, prefix: strings.Repeat("p", maxObjectKeyLen-len(fixtureID)+1),
			reason: ReasonBadNotification,
		},
		{
			name: "configured prefix too long", key: fixtureID, prefix: del,
			want: strings.Repeat("p", maxObjectKeyLen-len(fixtureID)+1), reason: ReasonBadNotification,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			body := mutate(t, map[string]any{"receipt.action.objectKey": tt.key, "receipt.action.objectKeyPrefix": tt.prefix})
			m, err := parseBoth(t, body, Filter{KeyPrefix: tt.want})
			checkReason(t, err, tt.reason)
			if tt.reason == 0 && m.Notification.Key != tt.out {
				t.Errorf("key = %q, want %q", m.Notification.Key, tt.out)
			}
		})
	}
}

// Edge case 40 (design §9): unexpected bucket or topic.
func TestParseFilter(t *testing.T) {
	t.Parallel()
	const topic = "arn:aws:sns:eu-west-1:111122223333:ses-inbound"
	raw := readFixture(t, "raw.json")
	tests := []struct {
		name   string
		body   string
		f      Filter
		reason Reason
	}{
		{name: "all match", body: raw, f: Filter{Bucket: "example-inbound-mail", TopicARN: topic, KeyPrefix: ""}},
		{name: "all match envelope", body: wrap(t, raw, topic), f: Filter{Bucket: "example-inbound-mail", TopicARN: topic}},
		{name: "other bucket", body: raw, f: Filter{Bucket: "example-other"}, reason: ReasonUnsupportedNotification},
		{name: "bucket case differs", body: raw, f: Filter{Bucket: "Example-Inbound-Mail"}, reason: ReasonUnsupportedNotification},
		{name: "other topic", body: raw, f: Filter{TopicARN: topic + "x"}, reason: ReasonUnsupportedNotification},
		{
			name: "other envelope topic", body: wrap(t, raw, topic+"x"), f: Filter{TopicARN: topic},
			reason: ReasonUnsupportedNotification,
		},
		{
			name: "envelope topic without filter", body: wrap(t, raw, topic+"x"), f: Filter{},
		},
		{
			name: "envelope without topic", body: `{"Type":"Notification","Message":` + mustMarshal(t, raw) + `}`,
			f: Filter{TopicARN: topic}, reason: ReasonUnsupportedNotification,
		},
		{
			name: "other action topic in envelope", body: wrap(t, mutate(t, map[string]any{"receipt.action.topicArn": topic + "x"}), topic),
			f: Filter{TopicARN: topic}, reason: ReasonUnsupportedNotification,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse(tt.body, tt.f)
			checkReason(t, err, tt.reason)
		})
	}
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func recipientList(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = "user@example.com"
	}
	return out
}

func TestParseInvalid(t *testing.T) {
	t.Parallel()
	raw := readFixture(t, "raw.json")
	env := readFixture(t, "envelope.json")
	m := func(edits map[string]any) string { return mutate(t, edits) }
	// envReplace edits the envelope fixture's top level, which starts with "Type".
	envReplace := func(with string) string {
		return strings.Replace(env, `"Type": "Notification",`, with, 1)
	}
	tests := []struct {
		name   string
		body   string
		reason Reason
	}{
		// Edge case 23 (design §9): invalid JSON.
		{name: "empty", body: "", reason: ReasonBadNotification},
		{name: "truncated", body: raw[:len(raw)/2], reason: ReasonBadNotification},
		{name: "array", body: "[]", reason: ReasonBadNotification},
		{name: "string", body: `"Received"`, reason: ReasonBadNotification},
		{name: "trailing data", body: raw + "{}", reason: ReasonBadNotification},
		// Edge case 47 (design §9): duplicate members and invalid UTF-8.
		{name: "invalid UTF-8", body: strings.Replace(raw, "Fixture", "Fi\xffture", 1), reason: ReasonBadNotification},
		{name: "lone surrogate escape", body: strings.Replace(raw, `"Fixture"`, `"Fi\ud800xture"`, 1), reason: ReasonBadNotification},
		{name: "duplicate member", body: strings.Replace(raw, `"notificationType": "Received",`, `"notificationType": "Received", "notificationType": "Received",`, 1), reason: ReasonBadNotification},
		{name: "duplicate nested member", body: strings.Replace(raw, `"recipients": [`, `"recipients": ["mallory@example.com"], "recipients": [`, 1), reason: ReasonBadNotification},
		// mail.timestamp is read leniently, but its value is still decoded strictly.
		{name: "duplicate member in timestamp", body: strings.Replace(raw, `"timestamp": "2026-12-13T09:15:02.104Z",
    "source"`, `"timestamp": {"a": 1, "a": 2},
    "source"`, 1), reason: ReasonBadNotification},
		{name: "invalid UTF-8 in timestamp", body: strings.Replace(raw, `"timestamp": "2026-12-13T09:15:02.104Z",
    "source"`, "\"timestamp\": \"2026-12-13T09:15:02\xffZ\",\n    \"source\"", 1), reason: ReasonBadNotification},
		{name: "duplicate unknown member", body: strings.Replace(raw, `"subject": "Fixture"`, `"subject": "Fixture", "subject": "x"`, 1), reason: ReasonBadNotification},
		{name: "envelope duplicate Type", body: envReplace(`"Type": "SubscriptionConfirmation", "Type": "Notification",`), reason: ReasonBadNotification},
		{name: "envelope duplicate Message", body: envReplace(`"Type": "Notification", "Message": "{}",`), reason: ReasonBadNotification},
		{name: "envelope duplicate TopicArn", body: envReplace(`"Type": "Notification", "TopicArn": "arn:aws:sns:eu-west-1:111122223333:other",`), reason: ReasonBadNotification},
		{name: "envelope duplicate unknown member", body: envReplace(`"Type": "Notification", "Subject": "x",`), reason: ReasonBadNotification},
		{name: "envelope invalid UTF-8", body: strings.Replace(env, `\"Fixture\"`, "\\\"Fi\xffxture\\\"", 1), reason: ReasonBadNotification},
		{name: "envelope lone surrogate", body: strings.Replace(env, `\"Fixture\"`, `\"Fi\ud800xture\"`, 1), reason: ReasonBadNotification},
		{name: "envelope escaped lone surrogate", body: strings.Replace(env, `\"Fixture\"`, `\"Fi\\ud800xture\"`, 1), reason: ReasonBadNotification},
		{name: "envelope duplicate inner member", body: strings.Replace(env, `\"subject\":\"Fixture\"`, `\"subject\":\"Fixture\",\"subject\":\"x\"`, 1), reason: ReasonBadNotification},
		{name: "case-folded envelope member", body: envReplace(`"type": "Notification",`), reason: ReasonBadNotification},
		{name: "neither shape", body: `{"mail":{}}`, reason: ReasonBadNotification},
		{name: "both shapes", body: `{"Type":"Notification","notificationType":"Received"}`, reason: ReasonBadNotification},
		// A complete, valid envelope that also claims to be a notification.
		{name: "both shapes, valid envelope", body: envReplace(`"Type": "Notification", "notificationType": "Received",`), reason: ReasonBadNotification},
		{name: "both shapes, valid notification", body: strings.Replace(raw, `"notificationType": "Received",`, `"notificationType": "Received", "Type": "SubscriptionConfirmation",`, 1), reason: ReasonBadNotification},
		{name: "envelope without message", body: `{"Type":"Notification"}`, reason: ReasonBadNotification},
		{name: "envelope null message", body: `{"Type":"Notification","Message":null}`, reason: ReasonBadNotification},
		{name: "envelope object message", body: `{"Type":"Notification","Message":{}}`, reason: ReasonBadNotification},
		{name: "envelope message not JSON", body: `{"Type":"Notification","Message":"hello"}`, reason: ReasonBadNotification},
		{name: "mail wrong type", body: m(map[string]any{"mail": "x"}), reason: ReasonBadNotification},
		{name: "recipient not a string", body: m(map[string]any{"receipt.recipients": []any{1}}), reason: ReasonBadNotification},
		// Edge case 46 (design §9).
		{name: "oversized body", body: `{"pad":"` + strings.Repeat("x", MaxBodyBytes) + `"}`, reason: ReasonBadNotification},

		// Edge case 22 (design §9): wrong notification type or action.
		{name: "bounce", body: m(map[string]any{"notificationType": "Bounce"}), reason: ReasonUnsupportedNotification},
		{name: "lower case type", body: m(map[string]any{"notificationType": "received"}), reason: ReasonUnsupportedNotification},
		{name: "null type", body: m(map[string]any{"notificationType": nil}), reason: ReasonBadNotification},
		{name: "sns action", body: m(map[string]any{"receipt.action.type": "SNS"}), reason: ReasonUnsupportedNotification},
		{name: "no action", body: m(map[string]any{"receipt.action": del}), reason: ReasonUnsupportedNotification},
		{name: "no bucket", body: m(map[string]any{"receipt.action.bucketName": del}), reason: ReasonUnsupportedNotification},
		{name: "no key", body: m(map[string]any{"receipt.action.objectKey": ""}), reason: ReasonUnsupportedNotification},
		{name: "no topic", body: m(map[string]any{"receipt.action.topicArn": del}), reason: ReasonUnsupportedNotification},
		{name: "unknown SNS type", body: `{"Type":"Other","Message":"{}"}`, reason: ReasonUnsupportedNotification},
		{name: "case-folded member", body: strings.Replace(raw, `"notificationType"`, `"NotificationType"`, 1), reason: ReasonBadNotification},

		{name: "no message id", body: m(map[string]any{"mail.messageId": del}), reason: ReasonBadNotification},
		{name: "upper case message id", body: m(map[string]any{"mail.messageId": "D6IITOBK75UR44P8KDNNP7G2N800"}), reason: ReasonBadNotification},
		{name: "message id with dash", body: m(map[string]any{"mail.messageId": "d6iitobk-75ur"}), reason: ReasonBadNotification},
		{name: "message id too long", body: m(map[string]any{"mail.messageId": strings.Repeat("a", maxMessageIDLen+1)}), reason: ReasonBadNotification},
		// The neighbours of [a-z0-9] in ASCII.
		{name: "message id with backtick", body: m(map[string]any{"mail.messageId": "abc`"}), reason: ReasonBadNotification},
		{name: "message id with brace", body: m(map[string]any{"mail.messageId": "abc{"}), reason: ReasonBadNotification},
		{name: "message id with slash", body: m(map[string]any{"mail.messageId": "abc/"}), reason: ReasonBadNotification},
		{name: "message id with colon", body: m(map[string]any{"mail.messageId": "abc:"}), reason: ReasonBadNotification},
		{name: "bucket with at", body: m(map[string]any{"receipt.action.bucketName": "ab@"}), reason: ReasonBadNotification},
		{name: "bucket with bracket", body: m(map[string]any{"receipt.action.bucketName": "ab["}), reason: ReasonBadNotification},
		{name: "bucket with backtick", body: m(map[string]any{"receipt.action.bucketName": "ab`"}), reason: ReasonBadNotification},
		{name: "bucket with brace", body: m(map[string]any{"receipt.action.bucketName": "ab{"}), reason: ReasonBadNotification},
		{name: "bucket with colon", body: m(map[string]any{"receipt.action.bucketName": "ab:"}), reason: ReasonBadNotification},
		{name: "bucket with space", body: m(map[string]any{"receipt.action.bucketName": "a b"}), reason: ReasonBadNotification},
		{name: "topic with tab", body: m(map[string]any{"receipt.action.topicArn": "arn\tx"}), reason: ReasonBadNotification},
		{name: "topic non-ASCII", body: m(map[string]any{"receipt.action.topicArn": "arn\u00e9"}), reason: ReasonBadNotification},
		{name: "bucket too short", body: m(map[string]any{"receipt.action.bucketName": "ab"}), reason: ReasonBadNotification},
		{name: "bucket too long", body: m(map[string]any{"receipt.action.bucketName": strings.Repeat("b", maxBucketLen+1)}), reason: ReasonBadNotification},
		{name: "bucket with slash", body: m(map[string]any{"receipt.action.bucketName": "a/b/c"}), reason: ReasonBadNotification},
		{name: "topic with space", body: m(map[string]any{"receipt.action.topicArn": "arn:aws:sns x"}), reason: ReasonBadNotification},
		{name: "topic with DEL", body: m(map[string]any{"receipt.action.topicArn": "arn\x7f"}), reason: ReasonBadNotification},
		{name: "topic too long", body: m(map[string]any{"receipt.action.topicArn": strings.Repeat("a", maxTopicARNLen+1)}), reason: ReasonBadNotification},

		// Edge case 28 (design §9): no recipients.
		{name: "empty recipients", body: m(map[string]any{"receipt.recipients": []any{}}), reason: ReasonBadNotification},
		{name: "null recipients", body: m(map[string]any{"receipt.recipients": nil}), reason: ReasonBadNotification},
		{name: "missing recipients", body: m(map[string]any{"receipt.recipients": del}), reason: ReasonBadNotification},
		// Edge case 27 (design §9).
		{name: "too many recipients", body: m(map[string]any{"receipt.recipients": recipientList(MaxRecipients + 1)}), reason: ReasonTooManyRecipients},
		{
			name:   "too many recipients with a bad one",
			body:   m(map[string]any{"receipt.recipients": append(recipientList(MaxRecipients), "bad\r\n@example.com")}),
			reason: ReasonTooManyRecipients,
		},

		// Edge case 33 (design §9): injection in a recipient or the sender.
		{name: "recipient CRLF", body: m(map[string]any{"receipt.recipients": []any{"a@example.com\r\nRCPT TO:<b@example.com>"}}), reason: ReasonBadNotification},
		{name: "recipient brackets", body: m(map[string]any{"receipt.recipients": []any{"<a@example.com>"}}), reason: ReasonBadNotification},
		{name: "recipient null", body: m(map[string]any{"receipt.recipients": []any{"a@example.com", nil}}), reason: ReasonBadNotification},
		{name: "recipient empty", body: m(map[string]any{"receipt.recipients": []any{""}}), reason: ReasonBadNotification},
		// Design §2.2: a forged-looking recipient rejects the whole notification wherever it sits, even next to
		// valid and grammar-failing ones, and even when it's too long as well.
		{
			name:   "forged after a grammar failure",
			body:   m(map[string]any{"receipt.recipients": []any{"a..b@example.com", "alice@example.com", "c@example.com\n"}}),
			reason: ReasonBadNotification,
		},
		{
			name:   "forged and too long",
			body:   m(map[string]any{"receipt.recipients": []any{"alice@example.com", strings.Repeat("a", 300) + "\r\n@example.com"}}),
			reason: ReasonBadNotification,
		},
		{name: "recipient bidi", body: m(map[string]any{"receipt.recipients": []any{"alice@example.com", "a\u202e@example.com"}}), reason: ReasonBadNotification},
		{name: "recipient NBSP", body: m(map[string]any{"receipt.recipients": []any{"a\u00a0b@example.com"}}), reason: ReasonBadNotification},
		{name: "sender LF", body: m(map[string]any{"mail.source": "a@example.net\nDATA"}), reason: ReasonBadNotification},
		{name: "sender brackets", body: m(map[string]any{"mail.source": "<a@example.net>"}), reason: ReasonBadNotification},
		{name: "sender no at", body: m(map[string]any{"mail.source": "MAILER-DAEMON"}), reason: ReasonBadNotification},
		// Edge case 12 (design §9): a missing or null sender isn't the null sender.
		{name: "sender missing", body: m(map[string]any{"mail.source": del}), reason: ReasonBadNotification},
		{name: "sender null", body: m(map[string]any{"mail.source": nil}), reason: ReasonBadNotification},
		{name: "sender number", body: m(map[string]any{"mail.source": 1}), reason: ReasonBadNotification},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse(tt.body, Filter{})
			checkReason(t, err, tt.reason)
			// The same notification inside an SNS envelope fails the same way.
			if strings.Contains(tt.body, `"notificationType"`) && !strings.Contains(tt.body, `"Type"`) &&
				utf8.ValidString(tt.body) {
				_, err := Parse(wrap(t, tt.body, "arn:aws:sns:eu-west-1:111122223333:ses-inbound"), Filter{})
				checkReason(t, err, tt.reason)
			}
		})
	}
}

// Edge case 46 (design §9): the 1 MiB limit is inclusive.
func TestParseBodyLimit(t *testing.T) {
	t.Parallel()
	raw := mutate(t, map[string]any{"pad": ""})
	pad := MaxBodyBytes - len(raw)
	exact := strings.Replace(raw, `"pad":""`, `"pad":"`+strings.Repeat("x", pad)+`"`, 1)
	if len(exact) != MaxBodyBytes {
		t.Fatalf("len = %d", len(exact))
	}
	if _, err := Parse(exact, Filter{}); err != nil {
		t.Errorf("body of exactly 1 MiB: %v", err)
	}
	if _, err := Parse(exact+" ", Filter{}); err == nil {
		t.Error("body over 1 MiB accepted")
	}
}

func TestParseRecipientLimit(t *testing.T) {
	t.Parallel()
	m, err := Parse(mutate(t, map[string]any{"receipt.recipients": recipientList(MaxRecipients)}), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Notification.Recipients) != MaxRecipients {
		t.Errorf("recipients = %d", len(m.Notification.Recipients))
	}
}

func TestParseMessageIDLimit(t *testing.T) {
	t.Parallel()
	// The longest ID, and one using every allowed character, including both ends of each range.
	for _, id := range []string{strings.Repeat("a", maxMessageIDLen), "abcdefghijklmnopqrstuvwxyz0123456789"} {
		m, err := parseBoth(t, mutate(t, map[string]any{"mail.messageId": id, "receipt.action.objectKey": id}), Filter{})
		if err != nil || m.Notification.SESMessageID != id || m.Notification.Key != id {
			t.Errorf("Parse = %q, %v", m.Notification.SESMessageID, err)
		}
	}
}

func TestParseLegacyBucket(t *testing.T) {
	t.Parallel()
	for _, b := range []string{
		"my-S3-bucket", "legacy_bucket.example", "abc", "azAZ09.-_", strings.Repeat("b", maxBucketLen),
	} {
		m, err := parseBoth(t, mutate(t, map[string]any{"receipt.action.bucketName": b}), Filter{})
		if err != nil || m.Notification.Bucket != b {
			t.Errorf("%q: %q, %v", b, m.Notification.Bucket, err)
		}
	}
}

// A topic ARN may use any visible ASCII (0x21 to 0x7E), up to the length cap.
func TestParseTopicARN(t *testing.T) {
	t.Parallel()
	for _, topic := range []string{"arn:!~x", strings.Repeat("a", maxTopicARNLen)} {
		m, err := parseBoth(t, mutate(t, map[string]any{"receipt.action.topicArn": topic}), Filter{})
		if err != nil || m.Notification.TopicARN != topic {
			t.Errorf("%q: %q, %v", topic, m.Notification.TopicARN, err)
		}
	}
}

// Errors never contain input, and address errors stay reachable.
func TestErrorText(t *testing.T) {
	t.Parallel()
	const canary = "canary7q3z"
	bodies := []string{
		mutate(t, map[string]any{"receipt.recipients": []any{canary + "\n@example.com"}}),
		mutate(t, map[string]any{"mail.source": "<" + canary + "@example.net>"}),
		mutate(t, map[string]any{"mail": canary}),
		`{"` + canary + `":` + canary + `}`,
		`{"Type":"Notification","Message":"` + canary + `"}`,
		mutate(t, map[string]any{"receipt.action.bucketName": canary + "/"}),
		mutate(t, map[string]any{"receipt.action.objectKey": canary}),
		// Decoder errors name a duplicate member, so they must be dropped at both levels.
		`{"` + canary + `":1,"` + canary + `":1}`,
		`{"Type":"Notification","Message":"{\"` + canary + `\":1,\"` + canary + `\":1}"}`,
		`{"Type":"Notification","Message":"{\"notificationType\":\"Received\",\"mail\":{\"` + canary + `\":1,\"` + canary + `\":1}}"}`,
	}
	for i, body := range bodies {
		_, err := Parse(body, Filter{})
		if err == nil {
			t.Fatalf("body %d accepted", i)
		}
		if strings.Contains(err.Error(), canary) {
			t.Errorf("body %d: error text contains input", i)
		}
	}
	_, err := Parse(bodies[0], Filter{})
	if !errors.Is(err, address.ErrForbidden) {
		t.Errorf("recipient error = %v, want address.ErrForbidden", err)
	}
	_, err = Parse(bodies[1], Filter{})
	if !errors.Is(err, address.ErrForbidden) {
		t.Errorf("sender error = %v, want address.ErrForbidden", err)
	}
	want := "sesnotify: bad_notification: invalid recipient: " + address.ErrForbidden.Error()
	if _, err := Parse(bodies[0], Filter{}); err.Error() != want {
		t.Errorf("text = %q, want %q", err.Error(), want)
	}
}

func TestLabels(t *testing.T) {
	t.Parallel()
	verdicts := map[Verdict]string{
		VerdictMissing: "missing", VerdictPass: "pass", VerdictFail: "fail", VerdictGray: "gray",
		VerdictProcessingFailed: "processing_failed", VerdictOther: "other", Verdict(200): "other",
	}
	for v, want := range verdicts {
		if v.String() != want {
			t.Errorf("Verdict(%d) = %q, want %q", v, v.String(), want)
		}
	}
	reasons := map[Reason]string{
		ReasonBadNotification: "bad_notification", ReasonUnsupportedNotification: "unsupported_notification",
		ReasonTooManyRecipients: "too_many_recipients", Reason(0): "unknown",
	}
	for r, want := range reasons {
		if r.String() != want {
			t.Errorf("Reason(%d) = %q, want %q", r, r.String(), want)
		}
	}
}

func checkReason(t *testing.T, err error, want Reason) {
	t.Helper()
	if want == 0 {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error = %v, want reason %v", err, want)
	}
	if e.Reason != want {
		t.Errorf("reason = %v, want %v (%v)", e.Reason, want, err)
	}
}

// Every error after the notification decodes carries mail.messageId when it is valid, for the DLQ attribute
// (design §3.9); an invalid ID is never carried.
func TestErrorSESMessageID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		edits map[string]any
		f     Filter
		want  string
	}{
		{name: "too many recipients", edits: map[string]any{"receipt.recipients": recipientList(MaxRecipients + 1)}, want: fixtureID},
		{name: "bad recipient", edits: map[string]any{"receipt.recipients": []any{"<a@example.com>"}}, want: fixtureID},
		{name: "bad sender", edits: map[string]any{"mail.source": del}, want: fixtureID},
		{name: "bad key", edits: map[string]any{"receipt.action.objectKey": "other"}, want: fixtureID},
		{name: "bad bucket", edits: map[string]any{"receipt.action.bucketName": "a/b"}, want: fixtureID},
		{name: "other bucket", edits: map[string]any{}, f: Filter{Bucket: "example-other"}, want: fixtureID},
		{name: "bad message id", edits: map[string]any{"mail.messageId": "A", "receipt.action.objectKey": "A"}},
		{name: "not received", edits: map[string]any{"notificationType": "Bounce"}, want: fixtureID},
		{name: "not S3", edits: map[string]any{"receipt.action.type": "SNS"}, want: fixtureID},
		{name: "no bucket", edits: map[string]any{"receipt.action.bucketName": del}, want: fixtureID},
		{name: "null type", edits: map[string]any{"notificationType": nil}, want: fixtureID},
		{name: "not received, bad id", edits: map[string]any{"notificationType": "Bounce", "mail.messageId": "A"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseBoth(t, mutate(t, tt.edits), tt.f)
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("error = %v", err)
			}
			if e.SESMessageID != tt.want {
				t.Errorf("SESMessageID = %q, want %q", e.SESMessageID, tt.want)
			}
			// Every case decodes, so the timestamp is kept whether or not the message ID is valid.
			if !e.Received.Equal(fixtureReceived) {
				t.Errorf("Received = %v", e.Received)
			}
		})
	}
}

// An error before the notification decodes has no timestamp.
func TestErrorReceivedUndecoded(t *testing.T) {
	t.Parallel()
	for _, body := range []string{`{"notificationType":"Received","mail":{"timestamp":"2026-12-13T09:15:02Z"}`, `[]`} {
		_, err := Parse(body, Filter{})
		if e, ok := errors.AsType[*Error](err); !ok || !e.Received.IsZero() {
			t.Errorf("Parse(%q) = %v", body, err)
		}
	}
}

// An unexpected SNS topic is found after the notification parses, so its error carries the message ID too.
func TestErrorSESMessageIDEnvelopeTopic(t *testing.T) {
	t.Parallel()
	_, err := Parse(wrap(t, readFixture(t, "raw.json"), fixtureTopic+"x"), Filter{TopicARN: fixtureTopic})
	checkReason(t, err, ReasonUnsupportedNotification)
	if idOf(err) != fixtureID {
		t.Errorf("SESMessageID = %q", idOf(err))
	}
	if e, ok := errors.AsType[*Error](err); !ok || !e.Received.Equal(fixtureReceived) {
		t.Errorf("Received = %v", err)
	}
}

// A null Type, Message or TopicArn counts as absent (design §2.2), so the body is a raw notification.
func TestParseNullEnvelopeMembers(t *testing.T) {
	t.Parallel()
	for _, k := range []string{"Type", "Message", "TopicArn"} {
		m, err := Parse(mutate(t, map[string]any{k: nil}), Filter{})
		if err != nil || m.Kind != KindNotification {
			t.Errorf("%s null: %v, %v", k, m.Kind, err)
		}
		_, err = Parse(mutate(t, map[string]any{k: 5}), Filter{})
		checkReason(t, err, ReasonBadNotification)
	}
}

func TestValidKeyPrefix(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"", "mail/", "a/b/", "Email", "pr\u00e9fixe/", strings.Repeat("p", maxObjectKeyLen-maxMessageIDLen)} {
		if !ValidKeyPrefix(p) {
			t.Errorf("%q rejected", p)
		}
	}
	for _, p := range []string{
		"/", "mail//", "../", "a/./", "a\nb/", "a\\b/", "a\u202eb/", "mail\xff/",
		strings.Repeat("p", maxObjectKeyLen-maxMessageIDLen+1),
	} {
		if ValidKeyPrefix(p) {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestValidBucketAndTopic(t *testing.T) {
	t.Parallel()
	for _, b := range []string{"abc", "Legacy_Bucket.1", strings.Repeat("b", maxBucketLen)} {
		if !ValidBucket(b) {
			t.Errorf("bucket %q rejected", b)
		}
	}
	for _, b := range []string{"", "ab", "a/b", "a b", strings.Repeat("b", maxBucketLen+1)} {
		if ValidBucket(b) {
			t.Errorf("bucket %q accepted", b)
		}
	}
	for _, a := range []string{"arn:aws:sns:eu-west-1:123456789012:t", strings.Repeat("a", maxTopicARNLen)} {
		if !ValidTopicARN(a) {
			t.Errorf("topic %q rejected", a)
		}
	}
	for _, a := range []string{"", "a b", "a\x7f", strings.Repeat("a", maxTopicARNLen+1)} {
		if ValidTopicARN(a) {
			t.Errorf("topic %q accepted", a)
		}
	}
}

// A configured prefix with invalid UTF-8 never yields a key.
func TestParseInvalidUTF8Prefix(t *testing.T) {
	t.Parallel()
	_, err := Parse(readFixture(t, "raw.json"), Filter{KeyPrefix: "mail\xff/"})
	checkReason(t, err, ReasonBadNotification)
}

// Edge case 49 (design §9): a recipient that only fails the recipient checks fails alone; the rest are delivered.
func TestParseGrammarFailure(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 65) + "@example.com"
	tests := []struct {
		raw string
		err error
	}{
		{"a..b@example.com", address.ErrLocalPart},
		{"john.@example.com", address.ErrLocalPart},
		{"a b@example.com", address.ErrLocalPart},
		{long, address.ErrLocalPart},
		{"postmaster", address.ErrNoAt},
		{"user@[192.0.2.1]", address.ErrDomain},
		{"user@-example.com", address.ErrDomain},
		{"a\ue000@example.com", address.ErrCodePoint},
		{"a\uffff@example.com", address.ErrCodePoint},
		{"a\u0378@example.com", address.ErrCodePoint},
		{strings.Repeat("a", 60) + "@" + strings.Repeat("b.", 100) + "com", address.ErrTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			t.Parallel()
			raw := []any{"alice@example.com", tt.raw, "bob@example.com"}
			m, err := parseBoth(t, mutate(t, map[string]any{"receipt.recipients": raw}), Filter{})
			if err != nil {
				t.Fatal(err)
			}
			r := m.Notification.Recipients
			if len(r) != 3 || r[0].err != nil || !is(t, r[0].addr, "alice@example.com") ||
				r[2].err != nil || !is(t, r[2].addr, "bob@example.com") {
				t.Fatal("valid recipients not kept in order")
			}
			// Identity, not errors.Is: a wrapper could carry the input.
			if !exactly(r[1].err, tt.err) || r[1].addr.IsValid() {
				t.Errorf("recipient 1: err %v, valid %v; want %v", r[1].err, r[1].addr.IsValid(), tt.err)
			}
		})
	}
}

// Every recipient failing the recipient checks still parses: the bridge sends all of them to the DLQ as bad_recipient.
func TestParseAllGrammarFailures(t *testing.T) {
	t.Parallel()
	m, err := Parse(mutate(t, map[string]any{"receipt.recipients": []any{"a..b@example.com", "postmaster"}}), Filter{})
	if err != nil || len(m.Notification.Recipients) != 2 {
		t.Fatalf("Parse = %v", err)
	}
	for i, r := range m.Notification.Recipients {
		if r.err == nil {
			t.Errorf("recipient %d has no error", i)
		}
	}
}

// h8 covers the raw strings in order, recipient-check failures included (design §3.4), and never prints.
func TestNotificationDigest(t *testing.T) {
	t.Parallel()
	raw := []string{"alice@example.com", "a..b@example.com", "Bob@Example.COM"}
	m, err := parseBoth(t, mutate(t, map[string]any{"receipt.recipients": []any{raw[0], raw[1], raw[2]}}), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	n := m.Notification
	if n.Digest() != address.Digest(raw) {
		t.Errorf("Digest = %s, want %s", n.Digest(), address.Digest(raw))
	}
	swapped, err := Parse(mutate(t, map[string]any{"receipt.recipients": []any{raw[2], raw[1], raw[0]}}), Filter{})
	if err != nil || swapped.Notification.Digest() == n.Digest() {
		t.Error("digest ignores order")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(verb, n); strings.Contains(out, n.Digest()) {
			t.Errorf("%s prints the digest", verb)
		}
	}
}

// A recipient-check failure fails only its own index wherever it sits, and several can sit among valid recipients.
func TestParseGrammarFailurePositions(t *testing.T) {
	t.Parallel()
	const bad = "a..b@example.com"
	for _, raw := range [][]string{
		{bad, "alice@example.com", "bob@example.com"},
		{"alice@example.com", "bob@example.com", "carol@example.com", bad},
		{bad, "alice@example.com", bad, "bob@example.com", bad},
		{"alice@example.com", bad},
	} {
		m, err := parseBoth(t, mutate(t, map[string]any{"receipt.recipients": raw}), Filter{})
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		r := m.Notification.Recipients
		if len(r) != len(raw) {
			t.Fatalf("%q: %d recipients", raw, len(r))
		}
		for i, s := range raw {
			if s == bad {
				if !exactly(r[i].err, address.ErrLocalPart) || r[i].addr.IsValid() {
					t.Errorf("%q index %d: err %v", raw, i, r[i].err)
				}
			} else if r[i].err != nil || !is(t, r[i].addr, s) {
				t.Errorf("%q index %d: err %v or wrong address", raw, i, r[i].err)
			}
		}
	}
}

// A recipient-check failure's error never carries the recipient.
func TestRecipientErrText(t *testing.T) {
	t.Parallel()
	const canary = "canary7q3z"
	for _, s := range []string{canary + "..x@example.com", canary, canary + "@[192.0.2.1]", strings.Repeat(canary, 30) + "@example.com"} {
		m, err := Parse(mutate(t, map[string]any{"receipt.recipients": []any{"alice@example.com", s}}), Filter{})
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		e := m.Notification.Recipients[1].err
		if e == nil || strings.Contains(e.Error(), canary) {
			t.Errorf("recipient error %v", e)
		}
	}
}

// Edge case 33 and design §2.2: every forbidden character class rejects the whole notification wherever the
// recipient sits, next to valid and grammar-failing ones, and when the recipient is also over-long (length must
// not be what classifies it). The error wraps address.ErrForbidden itself.
func TestParseForgedRecipient(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 300)
	for _, r := range []rune{
		0x00, '\t', '\n', '\r', 0x7f, '<', '>', 0x85, 0xa0, 0x2003, 0x3000, 0x2028, 0x2029, 0x200b, 0x202e, 0xfeff,
	} {
		for _, forged := range []string{"a" + string(r) + "b@example.com", long + string(r) + "@example.com"} {
			for _, raw := range [][]string{
				{forged},
				{forged, "alice@example.com"},
				{"alice@example.com", "a..b@example.com", forged},
				{"postmaster", forged, "alice@example.com"},
			} {
				_, err := parseBoth(t, mutate(t, map[string]any{"receipt.recipients": raw}), Filter{})
				checkReason(t, err, ReasonBadNotification)
				if !exactly(errors.Unwrap(err), address.ErrForbidden) || idOf(err) != fixtureID {
					t.Errorf("U+%04X in %d recipients: %v, id %q", r, len(raw), err, idOf(err))
				}
			}
		}
	}
	// An empty recipient keeps its own error. (Invalid UTF-8 never gets this far: the decoder rejects it.)
	raw := []string{"alice@example.com", "a..b@example.com", ""}
	_, err := parseBoth(t, mutate(t, map[string]any{"receipt.recipients": raw}), Filter{})
	checkReason(t, err, ReasonBadNotification)
	if !exactly(errors.Unwrap(err), address.ErrEmpty) {
		t.Errorf("empty recipient: %v", err)
	}
}

// h8 against an independent SHA-256 of the raw strings joined by NUL: lower-case hex, 8 characters, covering a
// grammar failure, case and order exactly as given.
func TestNotificationDigestOracle(t *testing.T) {
	t.Parallel()
	ref := func(raw ...string) string {
		h := sha256.Sum256([]byte(strings.Join(raw, "\x00")))
		return hex.EncodeToString(h[:4])
	}
	digest := func(raw ...string) string {
		t.Helper()
		m, err := parseBoth(t, mutate(t, map[string]any{"receipt.recipients": raw}), Filter{})
		if err != nil {
			t.Fatal(err)
		}
		return m.Notification.Digest()
	}
	for _, raw := range [][]string{
		{"alice@example.com"},
		{"Alice@Example.COM", "bob+lists@example.com"},
		{"alice@example.com", "a..b@example.com", "postmaster"},
		{"postmaster", "alice@example.com"},
	} {
		got := digest(raw...)
		if got != ref(raw...) {
			t.Errorf("%q: digest %s, want %s", raw, got, ref(raw...))
		}
		if len(got) != 8 || strings.Trim(got, "0123456789abcdef") != "" {
			t.Errorf("digest %q isn't 8 lower-case hex characters", got)
		}
	}
	// Only the failed entry differs, so a digest that skipped it would match.
	if digest("alice@example.com", "a..b@example.com") == digest("alice@example.com", "a..c@example.com") {
		t.Error("digest ignores a grammar failure")
	}
	// The fixture's h8, pinned so that any change to the tag's hash input is visible.
	m, err := Parse(readFixture(t, "raw.json"), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Notification.Digest(); got != ref("alice@example.com", "bob+lists@example.com") {
		t.Errorf("fixture digest %s", got)
	}
	for _, v := range []any{m, &m, m.Notification, &m.Notification, m.Notification.Recipients} {
		checkUnprintable(t, v, m.Notification.Digest())
	}
}

// checkUnprintable fails if fmt or JSON output of v contains h8 or an address from testdata/raw.json.
func checkUnprintable(t *testing.T, v any, h8 string) {
	t.Helper()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
		if out := fmt.Sprintf(verb, v); strings.Contains(out, h8) || leaksFixture(out) {
			t.Errorf("%s of %T prints the digest or an address", verb, v)
		}
	}
	if b, err := json.Marshal(v); err == nil && (strings.Contains(string(b), h8) || leaksFixture(string(b))) {
		t.Errorf("JSON of %T contains the digest or an address", v)
	}
}

// exactly reports whether err is want itself, not a wrapper that could add input.
func exactly(err, want error) bool { return errors.Is(err, want) && errors.Unwrap(err) == nil }

// The accessor returns the address with no error, or the zero Address with the recipient-check error.
func TestRecipientAddress(t *testing.T) {
	t.Parallel()
	m, err := Parse(mutate(t, map[string]any{"receipt.recipients": []any{"alice@example.com", "a..b@example.com"}}), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := m.Notification.Recipients[0].Address()
	if err != nil || !is(t, a, "alice@example.com") {
		t.Errorf("valid recipient: %v", err)
	}
	b, err := m.Notification.Recipients[1].Address()
	if !exactly(err, address.ErrLocalPart) || b.IsValid() {
		t.Errorf("failed recipient: %v, valid %v", err, b.IsValid())
	}
}

// A zero Notification has no h8, and asking for one panics rather than returning something a tag could hold.
func TestZeroNotificationDigest(t *testing.T) {
	t.Parallel()
	m, err := Parse(readFixture(t, "subscription.json"), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Error("no panic")
		}
	}()
	_ = m.Notification.Digest()
}

// leaksFixture reports whether out contains an address from testdata/raw.json.
func leaksFixture(out string) bool {
	for _, a := range []string{"alice@example.com", "bob+lists@example.com", "sender@example.net", "alice", "sender@"} {
		if strings.Contains(out, a) {
			return true
		}
	}
	return false
}

func TestZeroRecipientAddress(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("no panic")
		}
	}()
	_, _ = Recipient{}.Address()
}
