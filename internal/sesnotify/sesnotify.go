// SPDX-License-Identifier: MIT

// Package sesnotify parses the SQS message bodies that carry Amazon SES receipt notifications (design §2) and
// classifies them.
//
// A body is either an SNS envelope (raw message delivery off) or the SES notification itself (raw message
// delivery on); the shape is detected per message. JSON is decoded with encoding/json/v2 defaults: member names
// match case-sensitively, duplicate names and invalid UTF-8 are rejected, and unknown members are ignored because
// AWS adds fields over time.
//
// Errors never contain input: decoder errors are dropped, and only fixed text and the input-free errors of
// package address are kept.
package sesnotify

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
)

const (
	// MaxBodyBytes is the largest SQS message body accepted, the SQS maximum of 1 MiB (design §2.1).
	MaxBodyBytes = 1 << 20
	// MaxRecipients is the largest recipient count the progress tag can hold (design §3.4).
	MaxRecipients = 1232
	// maxMessageIDLen caps mail.messageId. SES IDs are about 40 characters; the cap leaves room for growth.
	maxMessageIDLen = 128
	// maxObjectKeyLen is the S3 object key limit in bytes.
	maxObjectKeyLen = 1024
	// maxBucketLen allows legacy us-east-1 bucket names.
	maxBucketLen = 255
	// setupObject is the name of the object SES writes, after the rule's prefix, when a receipt rule with an S3
	// action is created or its recipients change. No real mail has it: a message's object is named after its ID,
	// which validMessageID limits to lower-case letters and digits.
	setupObject = "AMAZON_SES_SETUP_NOTIFICATION"
	// maxTopicARNLen is well above the 256-character topic name plus the ARN prefix.
	maxTopicARNLen = 1024
)

// Kind says what a parsed body is.
type Kind uint8

const (
	// KindNotification is an SES Received notification for an S3 action.
	KindNotification Kind = iota + 1
	// KindSubscription is an SNS SubscriptionConfirmation or UnsubscribeConfirmation: count it, delete it, and
	// never follow its SubscribeURL (design §2.1).
	KindSubscription
	// KindSetup is the notification SES publishes for the test object it writes when a receipt rule is created
	// or its recipients change: count it and delete it. It carries no mail (design §2.2).
	KindSetup
)

// Message is a parsed SQS body. Notification is set only when Kind is KindNotification.
type Message struct {
	Kind         Kind
	Notification Notification
}

// Notification is the part of an SES notification that the bridge uses (design §2.2).
type Notification struct {
	// SESMessageID is mail.messageId, checked against [a-z0-9]+; it's safe to log.
	SESMessageID string
	// Sender is mail.source as a reverse-path; it may be the null reverse-path.
	Sender address.Address
	// Recipients is receipt.recipients, in order, never empty and at most MaxRecipients long. An entry may have
	// failed the recipient checks of address.Parse (Recipient.Address).
	Recipients []Recipient
	// Bucket and Key locate the S3 object.
	Bucket string
	Key    string
	// TopicARN is receipt.action.topicArn.
	TopicARN string
	// Spam and Virus are the receipt verdicts (design §3.8).
	Spam  Verdict
	Virus Verdict
	// Received is mail.timestamp, or the zero time when it's missing or isn't an RFC 3339 string (design §3.10).
	Received time.Time
	// digest returns h8. It sits behind a func so fmt can't print it (design §5.2: h8 is never logged).
	digest func() string
}

// Digest returns h8 over the raw recipient strings (design §3.4), for the progress tag only. Never log it.
// It panics on a zero Notification, such as that of a Message of any other Kind: an empty h8 must never reach a tag.
func (n Notification) Digest() string {
	if n.digest == nil {
		panic("sesnotify: Digest on a zero Notification")
	}
	return n.digest()
}

// Recipient is one entry of receipt.recipients. Its fields are unexported so the recipient error can't be
// skipped: the Address of a failed recipient is the zero Address, which panics in use.
type Recipient struct {
	addr address.Address
	err  error
}

// Address returns the recipient, or the zero Address and an error when the recipient fails address.Parse (the
// RFC 5321 grammar, the length limits or the code-point rule) but holds nothing a forged notification would
// (address.CheckForged). Every such error, whichever it is, means the same: the index is a permanent
// failure of its own, DLQ reason bad_recipient, and must never be looked up, deduped or sent (design §3.2). The
// error is one of the input-free address errors.
// It panics on a zero Recipient, which came from no notification.
func (r Recipient) Address() (address.Address, error) {
	if r.err == nil && !r.addr.IsValid() {
		panic("sesnotify: Address on a zero Recipient")
	}
	return r.addr, r.err
}

// Filter holds the optional checks of design §2.2. A zero field allows anything.
type Filter struct {
	// Bucket is S3_BUCKET.
	Bucket string
	// KeyPrefix is S3_KEY_PREFIX. A prefix the notification states (in objectKey or objectKeyPrefix) must equal
	// it; when the notification states none, it is assumed, not checked (design §2.2). Validate it at start-up
	// with ValidKeyPrefix.
	KeyPrefix string
	// TopicARN is the expected SNS topic ARN.
	TopicARN string
}

// Verdict is the status of an SES spam or virus verdict.
type Verdict uint8

const (
	// VerdictMissing means the notification has no status for the verdict, for example because scanning is off.
	VerdictMissing Verdict = iota
	// VerdictPass is the SES status PASS.
	VerdictPass
	// VerdictFail is the SES status FAIL.
	VerdictFail
	// VerdictGray is the SES status GRAY.
	VerdictGray
	// VerdictProcessingFailed is the SES status PROCESSING_FAILED.
	VerdictProcessingFailed
	// VerdictOther is a status that SES doesn't document.
	VerdictOther
)

// String returns a fixed label for metrics.
func (v Verdict) String() string {
	switch v {
	case VerdictMissing:
		return "missing"
	case VerdictPass:
		return "pass"
	case VerdictFail:
		return "fail"
	case VerdictGray:
		return "gray"
	case VerdictProcessingFailed:
		return "processing_failed"
	case VerdictOther:
		return "other"
	}
	return "other"
}

// Reason is the DLQ reason code for a body that can't be processed (design §3.9).
type Reason uint8

const (
	// ReasonBadNotification is a body that doesn't decode or fails validation.
	ReasonBadNotification Reason = iota + 1
	// ReasonUnsupportedNotification is a valid body the bridge doesn't handle, or one outside the allowlists.
	ReasonUnsupportedNotification
	// ReasonTooManyRecipients is more than MaxRecipients recipients.
	ReasonTooManyRecipients
)

// String returns the reason code.
func (r Reason) String() string {
	switch r {
	case ReasonBadNotification:
		return "bad_notification"
	case ReasonUnsupportedNotification:
		return "unsupported_notification"
	case ReasonTooManyRecipients:
		return "too_many_recipients"
	}
	return "unknown"
}

// Error is a permanent parse failure. Its text never contains input.
type Error struct {
	Reason Reason
	// SESMessageID is mail.messageId when it was valid before the failure, else empty. It's safe to log and fills
	// the bridge_ses_message_id DLQ attribute (design §3.9).
	SESMessageID string
	// Received is mail.timestamp when the notification decoded and had a readable one, else the zero time; it
	// sets the bridge_redrive_by DLQ attribute (design §3.10).
	Received time.Time
	msg      string
	err      error
}

func (e *Error) Error() string {
	s := "sesnotify: " + e.Reason.String() + ": " + e.msg
	if e.err != nil {
		s += ": " + e.err.Error()
	}
	return s
}

// Unwrap returns the address error, if any.
func (e *Error) Unwrap() error { return e.err }

func bad(msg string) *Error         { return &Error{Reason: ReasonBadNotification, msg: msg} }
func unsupported(msg string) *Error { return &Error{Reason: ReasonUnsupportedNotification, msg: msg} }

// envelope is the top level of a body: an SNS envelope, or a raw notification seen through notificationType.
type envelope struct {
	Type             *string `json:"Type"`
	Message          *string `json:"Message"`
	TopicARN         string  `json:"TopicArn"`
	NotificationType *string `json:"notificationType"`
}

type notification struct {
	NotificationType *string `json:"notificationType"`
	Mail             struct {
		Source    *string        `json:"source"`
		MessageID string         `json:"messageId"`
		Timestamp jsontext.Value `json:"timestamp"`
	} `json:"mail"`
	Receipt struct {
		Recipients   []string `json:"recipients"`
		SpamVerdict  verdict  `json:"spamVerdict"`
		VirusVerdict verdict  `json:"virusVerdict"`
		Action       action   `json:"action"`
	} `json:"receipt"`
}

type verdict struct {
	Status *string `json:"status"`
}

type action struct {
	Type            string  `json:"type"`
	TopicARN        string  `json:"topicArn"`
	BucketName      string  `json:"bucketName"`
	ObjectKey       string  `json:"objectKey"`
	ObjectKeyPrefix *string `json:"objectKeyPrefix"`
}

// Parse parses and classifies an SQS message body. Every error is an *Error.
func Parse(body string, f Filter) (Message, error) {
	if len(body) > MaxBodyBytes {
		return Message{}, bad("body over 1 MiB")
	}
	var env envelope
	if json.Unmarshal([]byte(body), &env) != nil {
		return Message{}, bad("body doesn't decode as an SNS envelope or a notification")
	}
	switch {
	case env.Type != nil && env.NotificationType != nil:
		return Message{}, bad("body is both an SNS envelope and a notification")
	case env.Type != nil:
		return parseEnvelope(env, f)
	}
	// Anything else is read as a raw notification, so its errors carry the message ID as in an envelope.
	return parseNotification(body, f)
}

func parseEnvelope(env envelope, f Filter) (Message, error) {
	switch *env.Type {
	case "SubscriptionConfirmation", "UnsubscribeConfirmation":
		return Message{Kind: KindSubscription}, nil
	case "Notification":
	default:
		return Message{}, unsupported("SNS message type isn't Notification")
	}
	if env.Message == nil {
		return Message{}, bad("SNS envelope has no Message")
	}
	m, err := parseNotification(*env.Message, f)
	if err != nil {
		return Message{}, err
	}
	if f.TopicARN != "" && env.TopicARN != f.TopicARN {
		e := unsupported("SNS topic isn't the expected one")
		e.SESMessageID, e.Received = m.Notification.SESMessageID, m.Notification.Received
		return Message{}, e
	}
	return m, nil
}

func parseNotification(s string, f Filter) (Message, error) {
	var n notification
	if json.Unmarshal([]byte(s), &n) != nil {
		return Message{}, bad("notification doesn't match the SES schema")
	}
	if isSetup(n, f) {
		return Message{Kind: KindSetup}, nil
	}
	out, e := validate(n, f)
	if e != nil {
		// Every error after decoding carries a valid message ID, for the DLQ attribute and logs (design §3.9).
		if validMessageID(n.Mail.MessageID) {
			e.SESMessageID = n.Mail.MessageID
		}
		e.Received = timestamp(n.Mail.Timestamp)
		return Message{}, e
	}
	return Message{Kind: KindNotification, Notification: out}, nil
}

// isSetup reports whether n is SES's notification for its setup object, in the expected bucket, topic and prefix.
// Anything less than an exact match, or a valid message ID, takes the normal path and so reaches the DLQ.
func isSetup(n notification, f Filter) bool {
	a := n.Receipt.Action
	if n.NotificationType == nil || *n.NotificationType != "Received" || a.Type != "S3" ||
		validMessageID(n.Mail.MessageID) || checkAction(a, f) != nil {
		return false
	}
	_, e := objectKey(a, setupObject, f.KeyPrefix)
	return e == nil
}

func validate(n notification, f Filter) (Notification, *Error) {
	if n.NotificationType == nil {
		return Notification{}, bad("notificationType is missing or null")
	}
	if *n.NotificationType != "Received" {
		return Notification{}, unsupported("notificationType isn't Received")
	}
	a := n.Receipt.Action
	if a.Type != "S3" {
		return Notification{}, unsupported("receipt action isn't S3")
	}
	if a.BucketName == "" || a.ObjectKey == "" || a.TopicARN == "" {
		return Notification{}, unsupported("S3 action lacks bucketName, objectKey or topicArn")
	}
	if !validMessageID(n.Mail.MessageID) {
		return Notification{}, bad("mail.messageId isn't [a-z0-9]+ within the length cap")
	}
	return notificationFields(n, f)
}

// notificationFields validates everything after mail.messageId.
func notificationFields(n notification, f Filter) (Notification, *Error) {
	a, id := n.Receipt.Action, n.Mail.MessageID
	out := Notification{
		SESMessageID: id,
		Bucket:       a.BucketName,
		TopicARN:     a.TopicARN,
		Spam:         parseVerdict(n.Receipt.SpamVerdict),
		Virus:        parseVerdict(n.Receipt.VirusVerdict),
		Received:     timestamp(n.Mail.Timestamp),
	}
	if e := checkAction(a, f); e != nil {
		return Notification{}, e
	}
	key, e := objectKey(a, id, f.KeyPrefix)
	if e != nil {
		return Notification{}, e
	}
	out.Key = key
	if out.Recipients, e = recipients(n.Receipt.Recipients); e != nil {
		return Notification{}, e
	}
	h8 := address.Digest(n.Receipt.Recipients)
	out.digest = func() string { return h8 }
	if n.Mail.Source == nil {
		return Notification{}, bad("mail.source is missing or null")
	}
	var err error
	if out.Sender, err = address.ParseReversePath(*n.Mail.Source); err != nil {
		return Notification{}, &Error{Reason: ReasonBadNotification, msg: "invalid mail.source", err: err}
	}
	return out, nil
}

func checkAction(a action, f Filter) *Error {
	if !validBucket(a.BucketName) {
		return bad("invalid bucketName")
	}
	if !ValidTopicARN(a.TopicARN) {
		return bad("invalid topicArn")
	}
	if f.Bucket != "" && a.BucketName != f.Bucket {
		return unsupported("bucket isn't the expected one")
	}
	if f.TopicARN != "" && a.TopicARN != f.TopicARN {
		return unsupported("topic isn't the expected one")
	}
	return nil
}

// objectKey returns the S3 key. SES documents objectKey as equal to mail.messageId, without the rule's prefix,
// but really sends it with the prefix (design §2.2), so both forms are accepted: the key must be a
// prefix followed by the message ID. A bare key gets the prefix from objectKeyPrefix, else from S3_KEY_PREFIX.
// For a bare key S3_KEY_PREFIX is an assumption, not a check: every action on the topic must use it.
func objectKey(a action, id, want string) (string, *Error) {
	prefix, ok := strings.CutSuffix(a.ObjectKey, id)
	if !ok {
		return "", bad("objectKey doesn't end with mail.messageId")
	}
	switch {
	case a.ObjectKeyPrefix != nil && prefix == "":
		prefix = *a.ObjectKeyPrefix
	case a.ObjectKeyPrefix != nil && prefix != *a.ObjectKeyPrefix:
		return "", bad("objectKey and objectKeyPrefix disagree")
	case a.ObjectKeyPrefix == nil && prefix == "":
		prefix = want
	}
	if want != "" && prefix != want {
		return "", unsupported("key prefix isn't the expected one")
	}
	key := prefix + id
	if !validKey(key) {
		return "", bad("invalid objectKey")
	}
	return key, nil
}

// validKey rejects keys over the S3 limit, control, format and line or paragraph separator characters,
// backslashes, and empty, "." or ".." path segments, so a key can't spoof a log line or escape its prefix at an
// endpoint that normalises paths.
func validKey(key string) bool {
	if len(key) > maxObjectKeyLen || !utf8.ValidString(key) || strings.ContainsFunc(key, forbiddenInKey) {
		return false
	}
	for seg := range strings.SplitSeq(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// recipients parses receipt.recipients. A forged-looking entry rejects the whole notification; any other Parse
// failure fails only its own index (design §2.2).
func recipients(raw []string) ([]Recipient, *Error) {
	if len(raw) == 0 {
		return nil, bad("receipt.recipients is empty")
	}
	if len(raw) > MaxRecipients {
		return nil, &Error{Reason: ReasonTooManyRecipients, msg: "more recipients than the progress tag holds"}
	}
	for _, s := range raw {
		if err := address.CheckForged(s); err != nil {
			return nil, &Error{Reason: ReasonBadNotification, msg: "invalid recipient", err: err}
		}
	}
	out := make([]Recipient, len(raw))
	for i, s := range raw {
		a, err := address.Parse(s)
		out[i] = Recipient{addr: a, err: err}
	}
	return out, nil
}

// timestamp reads mail.timestamp leniently: it only sets a DLQ deadline, so a missing, non-string or
// unparseable value is the zero time rather than a failure.
func timestamp(raw jsontext.Value) time.Time {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	// Year 0000 with a positive offset parses, but falls before year 1 in UTC, which RFC 3339 can't write back.
	if err != nil || t.UTC().Year() < 1 {
		return time.Time{}
	}
	return t
}

func parseVerdict(v verdict) Verdict {
	if v.Status == nil {
		return VerdictMissing
	}
	switch *v.Status {
	case "PASS":
		return VerdictPass
	case "FAIL":
		return VerdictFail
	case "GRAY":
		return VerdictGray
	case "PROCESSING_FAILED":
		return VerdictProcessingFailed
	}
	return VerdictOther
}

func validMessageID(s string) bool {
	if s == "" || len(s) > maxMessageIDLen {
		return false
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// validBucket accepts current S3 bucket names and legacy us-east-1 ones (upper case and underscores).
func validBucket(s string) bool {
	if len(s) < 3 || len(s) > maxBucketLen {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func printableASCII(s string) bool {
	for _, c := range []byte(s) {
		if c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

// ValidBucket reports whether s passes the bucket-name check notifications get (design §2.2), for S3_BUCKET.
func ValidBucket(s string) bool { return validBucket(s) }

// ValidTopicARN reports whether s passes the topic-ARN check notifications get (design §2.2), for the expected
// topic ARN.
func ValidTopicARN(s string) bool { return s != "" && len(s) <= maxTopicARNLen && printableASCII(s) }

// ValidKeyPrefix reports whether p can prefix an object key: the key rules of design §2.2, with room left for a
// message ID. The empty prefix is valid.
func ValidKeyPrefix(p string) bool {
	return validKey(p + strings.Repeat("a", maxMessageIDLen))
}

// forbiddenInKey reports C0 and C1 controls, DEL, backslash, and format (bidi, zero-width) and line or paragraph
// separator characters.
func forbiddenInKey(r rune) bool {
	return r < ' ' || r == '\\' || (r >= 0x7f && r <= 0x9f) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}
