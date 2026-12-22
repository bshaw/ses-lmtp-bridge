// SPDX-License-Identifier: MIT

package bridge

import (
	"crypto/tls"

	"github.com/bshaw/ses-lmtp-bridge/internal/awsclient"
	"github.com/bshaw/ses-lmtp-bridge/internal/lmtp"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
	"github.com/bshaw/ses-lmtp-bridge/internal/sesnotify"
)

// Outcomes of a message, the outcome label of seslmtp_messages_finished_total.
const (
	outcomeCompleted    = "completed"     // every index delivered or dropped by policy; SQS message deleted
	outcomeDeadLettered = "dead_lettered" // sent to the DLQ (whole or remainder); SQS message deleted
	outcomeRetry        = "retry"         // released for a retry with backoff, or left to reappear
	outcomeConfirmation = "confirmation"  // an SNS subscription confirmation, deleted unread
	outcomeSetup        = "setup"         // SES's notification for its setup object, deleted
)

// Per-index results, the result label of seslmtp_recipients_total (design §7).
const (
	resultDelivered = "delivered"
	resultDeduped   = "deduped"
	resultTemp      = "temp_failed"
	resultPerm      = "perm_failed"
	resultDropped   = "dropped_by_policy"
)

// Reason codes (design §3.9) the bridge itself produces. The others come from sesnotify and lmtp.
const (
	reasonBadObject        = "bad_object"
	reasonObjectMissing    = "object_missing"
	reasonEncrypted        = "encrypted_object_unsupported"
	reasonTooLarge         = "too_large"
	reasonTagCapacity      = "tag_capacity"
	reasonConfigConflict   = "config_conflict"
	reasonUnknownRecipient = "unknown_recipient"
	reasonBadRecipient     = "bad_recipient"
	reasonVirus            = "virus"
	reasonSpam             = "spam"
)

// dlqReasons lists every DLQ reason code (design §3.9).
var dlqReasons = []string{
	sesnotify.ReasonBadNotification.String(), sesnotify.ReasonUnsupportedNotification.String(), reasonBadObject,
	reasonObjectMissing, reasonEncrypted, reasonTooLarge, sesnotify.ReasonTooManyRecipients.String(),
	reasonTagCapacity, reasonConfigConflict, reasonUnknownRecipient, reasonBadRecipient,
	lmtp.ReasonRcptRejected.String(), lmtp.ReasonRejected.String(), lmtp.ReasonSMTPUTF8.String(),
	lmtp.ReasonQuota.String(), reasonVirus, reasonSpam,
}

// Operations, the op label of seslmtp_aws_errors_total.
const (
	opGetObject     = "GetObject"
	opHeadObject    = "HeadObject"
	opGetTags       = "GetObjectTagging"
	opPutTags       = "PutObjectTagging"
	opDeleteObject  = "DeleteObject"
	opDeleteMessage = "DeleteMessage"
	opRelease       = "ChangeMessageVisibility"
	opSendDLQ       = "SendMessage"
)

// Metrics are the bridge's metrics (design §7). Every label value is declared here.
type Metrics struct {
	received        *obs.Counter
	finished        *obs.Counter
	recipients      *obs.Counter
	dlq             *obs.Counter
	awsErrors       *obs.Counter
	lmtpFailures    *obs.Counter
	tlsGroups       *obs.Counter
	verdicts        *obs.Counter
	size            *obs.Histogram
	duration        *obs.Histogram
	age             *obs.Histogram
	receiveCount    *obs.Histogram
	lastDelivery    *obs.Gauge
	conflicts       *obs.Counter
	holdFailed      *obs.Counter
	unreadable      *obs.Counter
	missing         *obs.Counter
	evictions       *obs.Counter
	unvalidated     *obs.Counter
	redrivePassed   *obs.Counter
	recordingFailed *obs.Counter
}

func names[T interface{ String() string }](vs ...T) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.String()
	}
	return out
}

// NewMetrics registers the bridge's metrics in reg.
func NewMetrics(reg *obs.Registry) *Metrics {
	classes := names(awsclient.ClassOther, awsclient.ClassCanceled, awsclient.ClassTLSPolicy,
		awsclient.ClassClockSkew, awsclient.ClassAuth, awsclient.ClassThrottle, awsclient.ClassServer,
		awsclient.ClassClient, awsclient.ClassNetwork)
	stages := names(lmtp.StageNone, lmtp.StageConnect, lmtp.StageGreeting, lmtp.StageLHLO, lmtp.StageStartTLS,
		lmtp.StageMail, lmtp.StageRcpt, lmtp.StageData, lmtp.StageBody, lmtp.StageDot)
	reasons := names(lmtp.ReasonNone, lmtp.ReasonInvalidMessage, lmtp.ReasonConnection, lmtp.ReasonTLSPolicy,
		lmtp.ReasonTLSVerify, lmtp.ReasonSession, lmtp.ReasonProtocol, lmtp.ReasonTempReply, lmtp.ReasonQuota,
		lmtp.ReasonTooLarge, lmtp.ReasonRcptRejected, lmtp.ReasonRejected, lmtp.ReasonSMTPUTF8,
		lmtp.ReasonSizeOverflow, lmtp.ReasonBody, lmtp.ReasonAborted)
	verdicts := names(sesnotify.VerdictMissing, sesnotify.VerdictPass, sesnotify.VerdictFail, sesnotify.VerdictGray,
		sesnotify.VerdictProcessingFailed, sesnotify.VerdictOther)
	sizeBuckets := []float64{1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20, 16 << 20, 48 << 20}
	timeBuckets := []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300, 900}
	return &Metrics{
		received: reg.Counter("seslmtp_messages_received_total", "SQS messages handed to the bridge."),
		finished: reg.Counter("seslmtp_messages_finished_total", "SQS messages the bridge finished with, by outcome.",
			obs.Label{Name: "outcome", Values: []string{
				outcomeCompleted, outcomeDeadLettered, outcomeRetry,
				outcomeConfirmation, outcomeSetup,
			}}),
		recipients: reg.Counter("seslmtp_recipients_total", "Recipient indices by result of an attempt.",
			obs.Label{Name: "result", Values: []string{
				resultDelivered, resultDeduped, resultTemp, resultPerm,
				resultDropped,
			}}),
		dlq: reg.Counter("seslmtp_dlq_sends_total", "Messages sent to the DLQ by the bridge, by reason.",
			obs.Label{Name: "reason", Values: dlqReasons}),
		awsErrors: reg.Counter("seslmtp_aws_errors_total", "Failed S3 and SQS calls by operation and error class.",
			obs.Label{Name: "op", Values: []string{
				opGetObject, opHeadObject, opGetTags, opPutTags, opDeleteObject,
				opDeleteMessage, opRelease, opSendDLQ,
			}},
			obs.Label{Name: "class", Values: classes}),
		lmtpFailures: reg.Counter("seslmtp_lmtp_failures_total",
			"LMTP transactions that ended early for every remaining recipient, by stage and reason.",
			obs.Label{Name: "stage", Values: stages}, obs.Label{Name: "reason", Values: reasons}),
		tlsGroups: reg.Counter("seslmtp_lmtp_tls_groups_total", "LMTP TLS handshakes by negotiated key exchange.",
			obs.Label{Name: "group", Values: names(lmtp.AllowedGroups...)}),
		verdicts: reg.Counter("seslmtp_verdicts_total", "SES verdicts by type and status.",
			obs.Label{Name: "type", Values: []string{"spam", "virus"}},
			obs.Label{Name: "status", Values: verdicts}),
		size: reg.Histogram("seslmtp_message_size_bytes", "Size of message bodies fetched for delivery.",
			sizeBuckets),
		duration: reg.Histogram("seslmtp_delivery_duration_seconds", "Duration of LMTP transactions.", timeBuckets),
		age: reg.Histogram("seslmtp_sqs_message_age_seconds", "Age of SQS messages when handled.",
			[]float64{1, 5, 30, 60, 300, 900, 3600, 21600, 86400, 604800}),
		receiveCount: reg.Histogram("seslmtp_sqs_receive_count", "ApproximateReceiveCount of handled messages.",
			[]float64{1, 2, 3, 5, 10, 20, 50, 100, 1000}),
		lastDelivery: reg.Gauge("seslmtp_last_delivery_timestamp_seconds",
			"Unix time of the last LMTP transaction that delivered to at least one recipient."),
		conflicts: reg.Counter("seslmtp_config_conflicts_total",
			"Objects whose progress tag belongs to another recipient list (config_conflict)."),
		holdFailed: reg.Counter("seslmtp_hold_failed_total", "config_conflict holds that couldn't be written."),
		unreadable: reg.Counter("seslmtp_unreadable_tags_total",
			"Reads of objects with a bridge tag the bridge can't understand; such objects are never deleted."),
		missing: reg.Counter("seslmtp_objects_missing_total",
			"Objects missing without a completion marker (object_missing): possible data loss."),
		evictions: reg.Counter("seslmtp_lru_evictions_total", "Per-object memory evictions by what was lost.",
			obs.Label{Name: "lost", Values: []string{"completed", "dlq_sent", "exact_size"}}),
		unvalidated: reg.Counter("seslmtp_unvalidated_bodies_total",
			"Message bodies read without a full-object checksum the SDK validates."),
		redrivePassed: reg.Counter("seslmtp_redrive_deadline_passed_total",
			"Redriven messages handled after their bridge_redrive_by deadline."),
		recordingFailed: reg.Counter("seslmtp_recording_failed_total",
			"Attempts whose delivered recipients couldn't be tagged; they may be delivered again."),
	}
}

func (m *Metrics) evicted(l lost) {
	if l.completed {
		m.evictions.Inc("completed")
	}
	if l.dlqSent {
		m.evictions.Inc("dlq_sent")
	}
	if l.exactSize {
		m.evictions.Inc("exact_size")
	}
}

func (m *Metrics) group(g tls.CurveID) {
	if g != 0 {
		m.tlsGroups.Inc(g.String())
	}
}
