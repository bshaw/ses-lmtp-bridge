// SPDX-License-Identifier: MIT

//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/bshaw/ses-lmtp-bridge/internal/testutil/dovecot"
)

// Canaries: addresses, a subject and body text distinctive enough that any appearance is a leak. The sender's
// domain is distinctive too, so no configuration value (dovecot.example.net, say) can match it.
const (
	canarySender   = "zq7sender@zq7mail.example.net"
	canaryStranger = "zq7stranger@example.com"
	canaryGhost    = "zq7ghost@example.com" // mapped, but Dovecot has no such user
	canaryBad      = "zq7..bad@example.com" // fails the recipient grammar
	canarySubject  = "canary subject qj5zq7"
	canaryText     = "canary body text xk4vw9"
)

// canaries holds the whole values and their token-shaped parts, which the logger's token filter would let
// through. Dovecot's reply texts (pinned by internal/lmtp's contract tests) are canaries too.
var canaries = []string{
	canarySender, canaryStranger, canaryGhost, canaryBad, "zq7sender", "zq7mail", "zq7stranger", "zq7ghost",
	"zq7..bad", "alice@example.com", "alice@", "full@example.com", "full@", "example.com", canarySubject,
	canaryText, "qj5zq7", "xk4vw9", "Quota exceeded (mailbox for user is full)", "User doesn't exist",
}

// formCount is how many forms each canary has: 4 plain ones, base64 in 2 alphabets at 3 alignments, and
// base32 at 5.
const formCount = 4 + 2*3 + 5

// forms returns c as written and in the encodings a leak might take: hex in either case, URL query escaping,
// base64 (standard and URL alphabets) at each of the three byte alignments c can have inside a longer
// encoded value, and unpadded base32 (the tag encoding, design §3.4) at each of its five, keeping only the
// characters c's bits alone decide.
func forms(c string) []string {
	h := hex.EncodeToString([]byte(c))
	out := []string{c, h, strings.ToUpper(h), url.QueryEscape(c)}
	aligned := func(encode func([]byte) string, bits, alignments int) {
		for k := range alignments {
			e := encode(append(make([]byte, k), c...))
			from, to := (8*k+bits-1)/bits, 8*(k+len(c))/bits // the characters wholly inside c's bits
			if to-from >= 6 {                                // shorter fragments would match by chance
				out = append(out, e[from:to])
			}
		}
	}
	aligned(base64.RawStdEncoding.EncodeToString, 6, 3)
	aligned(base64.RawURLEncoding.EncodeToString, 6, 3)
	aligned(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString, 5, 5)
	return out
}

// leaks returns the canaries out holds, in any of their forms. The plain forms match in any letter case, as
// a normalised address would appear; the encoded ones only exactly.
func leaks(out string, canaries []string) []string {
	lower := strings.ToLower(out)
	var found []string
	for _, c := range canaries {
		f := forms(c)
		plain := slices.ContainsFunc([]string{f[0], f[3]}, func(s string) bool {
			return strings.Contains(lower, strings.ToLower(s))
		})
		if plain || slices.ContainsFunc(f, func(s string) bool { return strings.Contains(out, s) }) {
			found = append(found, c)
		}
	}
	return found
}

// canaryH8 is the digest the bridge computes for a recipient list (design §3.4), which §5.2 keeps out of
// logs, metrics and DLQ attributes.
func canaryH8(recipients ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(recipients, "\x00")))
	return hex.EncodeToString(sum[:])[:8]
}

// The positive control: leaks catches a canary in every form, on its own or inside a longer value at each
// alignment, and finds nothing in clean output.
func TestLeaksCatches(t *testing.T) {
	t.Parallel()
	c := canaryStranger
	cases := map[string]string{
		"raw": "x " + c + " y", "upper": "x " + strings.ToUpper(c), "hex": hex.EncodeToString([]byte("ab" + c)),
		"HEX": strings.ToUpper(hex.EncodeToString([]byte(c))), "query": "a=" + url.QueryEscape(c),
	}
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding)
	for k, pad := range []string{"", "x", "xy", "xyz", "wxyz"} {
		in := []byte(pad + c + "z")
		cases["base32 offset "+pad] = b32.EncodeToString(in)
		if k < 3 {
			cases["base64 offset "+pad] = base64.StdEncoding.EncodeToString(in)
			cases["base64url offset "+pad] = base64.RawURLEncoding.EncodeToString(in)
		}
	}
	for name, out := range cases {
		if got := leaks(out, []string{c}); len(got) != 1 {
			t.Errorf("%s: leaks found %v, want the canary", name, got)
		}
	}
	// A canary too short for its encoded forms would be checked raw only.
	for _, c := range canaries {
		if n := len(forms(c)); n != formCount {
			t.Errorf("canary %q has %d forms, want %d", c, n, formCount)
		}
	}
	if got := leaks("level=info msg=stopped seslmtp_messages_finished_total 3", canaries); len(got) != 0 {
		t.Errorf("leaks found %v in clean output", got)
	}
}

// canaryMail is a message whose headers and body carry the canaries.
func canaryMail(id string) string {
	return "From: Zq7 <" + canarySender + ">\r\nTo: alice@example.com\r\nSubject: " + canarySubject +
		"\r\nMessage-ID: <" + id + "@zq7mail.example.net>\r\n\r\n" + canaryText + "\r\n"
}

// notify publishes a notification of type kind for the object named by id, with the given verdicts and the
// headers SES copies into every Received notification.
func (e *env) notify(kind, id string, recipients []string, virus, spam string) {
	e.t.Helper()
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	from := "Zq7 <" + canarySender + ">"
	b, err := json.Marshal(map[string]any{
		"notificationType": kind,
		"receipt": map[string]any{
			"timestamp": now, "processingTimeMillis": 406, "recipients": recipients,
			"spamVerdict": map[string]string{"status": spam}, "virusVerdict": map[string]string{"status": virus},
			"action": map[string]string{
				"type": "S3", "topicArn": e.topicARN, "bucketName": bucket, "objectKey": keyPrefix + id,
			},
		},
		"mail": map[string]any{
			"timestamp": now, "source": canarySender, "messageId": id, "destination": recipients,
			"headers": []map[string]string{
				{"name": "From", "value": from}, {"name": "Subject", "value": canarySubject},
			},
			"commonHeaders": map[string]any{
				"from": []string{from}, "to": recipients, "subject": canarySubject,
				"messageId": "<" + id + "@zq7mail.example.net>",
			},
		},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.publish(string(b))
}

func (e *env) publish(body string) {
	e.t.Helper()
	if _, err := e.sns.Publish(e.t.Context(), &sns.PublishInput{
		TopicArn: aws.String(e.topicARN), Message: aws.String(body),
		Subject: aws.String("Amazon SES Email Receipt Notification"),
	}); err != nil {
		e.t.Fatalf("Publish: %v", err)
	}
}

// putCanary stores an object; tagging, if set, is its tag set as a URL query string.
func (e *env) putCanary(id, body, tagging string, meta map[string]string) {
	e.t.Helper()
	in := &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(keyPrefix + id), Body: strings.NewReader(body), Metadata: meta,
	}
	if tagging != "" {
		in.Tagging = aws.String(tagging)
	}
	if _, err := e.s3.PutObject(e.t.Context(), in); err != nil {
		e.t.Fatalf("PutObject: %v", err)
	}
}

// canaryCase is one message of TestCanary: its object, its notification and its outcome.
type canaryCase struct {
	id         string
	kind       string // notification type; "" is Received
	recipients []string
	virus      string // verdicts; "" is PASS
	spam       string
	missing    bool   // no object
	empty      bool   // a zero-byte object
	tagging    string // the object's tags before the bridge sees it
	meta       map[string]string
	reason     string // DLQ reason; "" is none (completed)
	tag        string // text the kept object's tags must hold; "" means no seslmtp- key at all
}

// tenTags fills S3's ten-tag limit, so no progress tag fits.
const tenTags = "t0=x&t1=x&t2=x&t3=x&t4=x&t5=x&t6=x&t7=x&t8=x&t9=x"

func canaryCases() []canaryCase {
	alice := []string{"alice@example.com"}
	encrypted := map[string]string{"x-amz-key-v2": "a2V5", "x-amz-cek-alg": "AES/GCM/NoPadding"}
	return []canaryCase{
		{id: "e2ecanarydeliver", recipients: alice, tag: "seslmtp-state=delivered"},
		// The progress tag carries the list's h8, which shows canaryH8 is the digest the bridge computes.
		{
			id: "e2ecanaryunknown", recipients: []string{"alice@example.com", canaryStranger},
			reason: "unknown_recipient", tag: "seslmtp-v1=" + canaryH8("alice@example.com", canaryStranger) + ".",
		},
		{id: "e2ecanarymissing", recipients: alice, missing: true, reason: "object_missing"},
		{id: "e2ecanaryencrypted", recipients: alice, meta: encrypted, reason: "encrypted_object_unsupported"},
		{id: "e2ecanaryempty", recipients: alice, empty: true, reason: "bad_object"},
		{id: "e2ecanaryvirus", recipients: alice, virus: "FAIL", reason: "virus"},
		{id: "e2ecanaryspam", recipients: alice, spam: "FAIL", reason: "spam"},
		// full's mailbox is over quota: Dovecot's 552 5.2.2 reply after DATA is permanent here.
		{id: "e2ecanaryquota", recipients: []string{"full@example.com"}, reason: "quota"},
		{id: "e2ecanaryghost", recipients: []string{canaryGhost}, reason: "rcpt_rejected"},
		{id: "e2ecanarybadrcpt", recipients: []string{canaryBad}, reason: "bad_recipient"},
		{
			id: "e2ecanaryconflict", recipients: alice, tagging: "seslmtp-v1=5a5a5a5a.AA",
			reason: "config_conflict", tag: "seslmtp-hold=",
		},
		{id: "e2ecanarycapacity", recipients: alice, tagging: tenTags, reason: "tag_capacity"},
		{id: "e2ecanarybounce", kind: "Bounce", recipients: alice, missing: true, reason: "unsupported_notification"},
	}
}

// send stores c's object and publishes its notification.
func (e *env) send(c canaryCase) {
	e.t.Helper()
	if !c.missing {
		body := canaryMail(c.id)
		if c.empty {
			body = ""
		}
		e.putCanary(c.id, body, c.tagging, c.meta)
	}
	e.notify(or(c.kind, "Received"), c.id, c.recipients, or(c.virus, "PASS"), or(c.spam, "PASS"))
}

// The canary test (design §5.2, §10): canary addresses, subject and body go through a delivery and a set of
// permanent failures, at debug level, and appear nowhere in the logs (stdout and stderr), /metrics, /healthz,
// /readyz, the DLQ's message attributes or the kept objects' tags, in any form leaks checks; no recipient
// list's h8 appears outside the tags. The retain policy keeps the delivered object, so its state tag is read
// too.
func TestCanary(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.Default, false)
	e.startBridge("QUOTA_POLICY=permanent", "SPAM_VERDICT_POLICY=dlq", "COMPLETION_POLICY=retain")
	cases := canaryCases()
	want := []string{" bad_notification"}
	h8s := []string{"5a5a5a5a"} // the conflict case's foreign h8, which the conflict path reads
	for _, c := range cases {
		e.send(c)
		if c.reason != "" {
			want = append(want, c.id+" "+c.reason)
		}
		h8s = append(h8s, canaryH8(c.recipients...))
	}
	// Cut off mid-value: a body that doesn't decode, holding a canary address.
	e.publish(`{"notificationType":"Received","mail":{"source":"` + canarySender)

	got, attrs := e.drainDLQ(len(want))
	slices.Sort(want)
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Errorf("DLQ entries (SES message ID, reason) = %q, want %q", got, want)
	}
	e.waitFor("the delivery to complete", time.Minute, func() bool { return e.metric(completed) == 1 })
	if n := len(e.dc.Messages(t, "alice@example.com")); n != 2 {
		t.Errorf("alice has %d messages, want 2: the delivery and the known part of the remainder", n)
	}
	outs := e.surfaces(attrs)
	for _, c := range cases {
		if !c.missing && !c.empty {
			outs["tags of "+c.id] = e.checkTags(c.id, c.tag)
		}
	}
	e.checkCanaries(outs, "e2ecanaryghost", h8s)
}

// A temporary failure (the tempfail profile's 452 4.2.2 for full) is retried until SQS moves the message to
// the DLQ, and the canaries stay out of every output on that path too.
func TestCanaryTemporary(t *testing.T) {
	t.Parallel()
	e := newEnv(t, dovecot.TempFail, false)
	e.startBridge()
	c := canaryCase{id: "e2ecanarytemp", recipients: []string{"alice@example.com", "full@example.com"}}
	e.send(c)
	got, attrs := e.drainDLQ(1)
	if !slices.Equal(got, []string{" "}) {
		t.Errorf("DLQ entries = %q, want SQS's own move, without bridge attributes", got)
	}
	outs := e.surfaces(attrs)
	// Alice's delivery is recorded under the list's h8.
	outs["tags of "+c.id] = e.checkTags(c.id, "seslmtp-v1="+canaryH8(c.recipients...)+".")
	e.checkCanaries(outs, c.id, []string{canaryH8(c.recipients...)})
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// checkTags returns a kept object's tags, one key=value per line, and fails unless they hold want, or no
// seslmtp- key at all when want is "", so the tag check can't pass on tags that were never written.
func (e *env) checkTags(id, want string) string {
	e.t.Helper()
	if !e.objectExists(id) {
		e.t.Errorf("object %s deleted, want kept", id)
		return ""
	}
	out, err := e.s3.GetObjectTagging(e.t.Context(), &s3.GetObjectTaggingInput{
		Bucket: aws.String(bucket), Key: aws.String(keyPrefix + id),
	})
	if err != nil {
		e.t.Fatalf("GetObjectTagging: %v", err)
	}
	var b strings.Builder
	for _, tag := range out.TagSet {
		b.WriteString(aws.ToString(tag.Key) + "=" + aws.ToString(tag.Value) + "\n")
	}
	tags := b.String()
	if want != "" && !strings.Contains(tags, want) || want == "" && strings.Contains(tags, "seslmtp-") {
		e.t.Errorf("tags of %s = %q, want %s", id, tags, or(want, "no seslmtp- key"))
	}
	return tags
}

// surfaces returns the outputs the canary check reads besides the logs and tags: DLQ attributes and the
// metrics port's three paths.
func (e *env) surfaces(attrs string) map[string]string {
	e.t.Helper()
	outs := map[string]string{"DLQ attributes": attrs}
	for _, path := range []string{"/metrics", "/healthz", "/readyz"} {
		_, b, err := e.get(path)
		if err != nil {
			e.t.Fatalf("GET %s: %v", path, err)
		}
		outs[path] = string(b)
	}
	if !strings.Contains(outs["/metrics"], "seslmtp_") {
		e.t.Fatal("/metrics holds no bridge series, so the leak check proves nothing")
	}
	return outs
}

// checkCanaries stops the bridge, adds its logs to outs and fails on any canary in any output, or any h8
// outside the tags. The logs must hold want, so the check can't pass on logs that weren't captured.
func (e *env) checkCanaries(outs map[string]string, want string, h8s []string) {
	e.t.Helper()
	e.stop()
	logs := e.bridge.Logs()
	if !strings.Contains(logs, `"msg":"stopped"`) || !strings.Contains(logs, want) {
		e.t.Fatalf("bridge logs lack the lines the test expects, so the leak check proves nothing\n%s", logs)
	}
	outs["logs"] = logs
	for _, h := range h8s {
		// All decimal digits could match a timestamp or a metric value by chance.
		if strings.Trim(h, "0123456789") == "" {
			e.t.Fatalf("h8 %s is all digits; change the fixture", h)
		}
	}
	for name, out := range outs {
		if found := leaks(out, canaries); len(found) != 0 {
			e.t.Errorf("%s hold canaries %q", name, found) // fixtures, never real data
		}
		if strings.HasPrefix(name, "tags of ") {
			continue // h8 belongs in the progress tag
		}
		for _, h := range h8s {
			if strings.Contains(out, h) || strings.Contains(out, strings.ToUpper(h)) {
				e.t.Errorf("%s hold the h8 %s", name, h)
			}
		}
	}
}

// drainDLQ receives n DLQ messages, deleting each, and returns one "<SES message ID> <reason>" entry per
// message and every attribute value, string or binary, one name=value per line, for the leak check.
func (e *env) drainDLQ(n int) (entries []string, all string) {
	e.t.Helper()
	var b strings.Builder
	e.waitFor("the DLQ messages", 2*time.Minute, func() bool {
		got, err := e.sqs.ReceiveMessage(e.t.Context(), &sqs.ReceiveMessageInput{
			QueueUrl: aws.String(e.dlqURL), WaitTimeSeconds: 1, MaxNumberOfMessages: 10,
			MessageAttributeNames: []string{"All"},
		})
		if err != nil {
			e.t.Fatalf("ReceiveMessage DLQ: %v", err)
		}
		for _, m := range got.Messages {
			a := m.MessageAttributes
			entries = append(entries,
				aws.ToString(a["bridge_ses_message_id"].StringValue)+" "+aws.ToString(a["bridge_reason"].StringValue))
			for k, v := range a {
				b.WriteString(k + "=" + aws.ToString(v.StringValue) + string(v.BinaryValue) + "\n")
			}
			if _, err := e.sqs.DeleteMessage(e.t.Context(), &sqs.DeleteMessageInput{
				QueueUrl: aws.String(e.dlqURL), ReceiptHandle: m.ReceiptHandle,
			}); err != nil {
				e.t.Fatalf("DeleteMessage DLQ: %v", err)
			}
		}
		return len(entries) >= n
	})
	return entries, b.String()
}
