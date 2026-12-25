// SPDX-License-Identifier: MIT

package lmtp

import (
	"crypto/x509"
	"errors"
	"fmt"
)

// Outcome is a recipient's final state for one delivery attempt. The zero value is Temporary, so a result
// that was never set can only cause a retry.
type Outcome uint8

// Outcomes.
const (
	Temporary Outcome = iota
	Delivered
	Permanent
)

func (o Outcome) String() string {
	switch o {
	case Temporary:
		return "temp_failed"
	case Delivered:
		return "delivered"
	case Permanent:
		return "perm_failed"
	}
	return fmt.Sprintf("outcome(%d)", uint8(o))
}

// Reason says why a recipient wasn't delivered. Its String is a metric label and DLQ reason.
type Reason uint8

// Reasons.
const (
	ReasonNone           Reason = iota // delivered
	ReasonInvalidMessage               // the Message failed validation: a bug in the caller
	ReasonConnection                   // dial, read or write failure, timeout or early EOF
	ReasonTLSPolicy                    // no TLS, no TLS 1.3 with an allowed ML-KEM group, or no STARTTLS (invariant 6)
	ReasonTLSVerify                    // the server certificate failed verification
	ReasonSession                      // greeting, LHLO or STARTTLS refused
	ReasonProtocol                     // malformed or unexpected reply
	ReasonTempReply                    // a 4xx reply
	ReasonQuota                        // x.2.2 (or a basic 552 outside MAIL): mailbox full
	ReasonTooLarge                     // x.2.3, a basic 552 to MAIL, or over the advertised SIZE
	ReasonRcptRejected                 // x.1.1, or a basic 550, 551 or 553 to RCPT: no such user
	ReasonRejected                     // any other 5xx
	ReasonSMTPUTF8                     // a UTF-8 address and a server without SMTPUTF8
	ReasonSizeOverflow                 // the body came out larger than declared; retry with MeasuredSize
	ReasonBody                         // reading the message body failed
	ReasonAborted                      // the context ended before the final "."
)

var reasonNames = [...]string{
	ReasonNone:           "none",
	ReasonInvalidMessage: "invalid_message",
	ReasonConnection:     "connection",
	ReasonTLSPolicy:      "tls_policy",
	ReasonTLSVerify:      "tls_verify",
	ReasonSession:        "session",
	ReasonProtocol:       "protocol",
	ReasonTempReply:      "temp_reply",
	ReasonQuota:          "quota",
	ReasonTooLarge:       "too_large",
	ReasonRcptRejected:   "rcpt_rejected",
	ReasonRejected:       "lmtp_rejected",
	ReasonSMTPUTF8:       "smtputf8_unsupported",
	ReasonSizeOverflow:   "size_overflow",
	ReasonBody:           "body_read",
	ReasonAborted:        "aborted",
}

func (r Reason) String() string {
	if int(r) < len(reasonNames) {
		return reasonNames[r]
	}
	return fmt.Sprintf("reason(%d)", uint8(r))
}

// Stage is the point in the conversation a result comes from.
type Stage uint8

// Stages, in conversation order.
const (
	StageNone Stage = iota
	StageConnect
	StageGreeting
	StageLHLO
	StageStartTLS
	StageMail
	StageRcpt
	StageData
	StageBody
	StageDot // the per-recipient replies after the final "."
)

var stageNames = [...]string{
	StageNone:     "none",
	StageConnect:  "connect",
	StageGreeting: "greeting",
	StageLHLO:     "lhlo",
	StageStartTLS: "starttls",
	StageMail:     "mail",
	StageRcpt:     "rcpt",
	StageData:     "data",
	StageBody:     "body",
	StageDot:      "dot",
}

func (s Stage) String() string {
	if int(s) < len(stageNames) {
		return stageNames[s]
	}
	return fmt.Sprintf("stage(%d)", uint8(s))
}

// Result is one recipient's result. It holds codes, never reply text.
type Result struct {
	Outcome  Outcome
	Reason   Reason
	Stage    Stage
	Code     int      // the basic reply code, 0 if there was no reply
	Enhanced Enhanced // zero unless the server advertised ENHANCEDSTATUSCODES
}

// Error describes why a transaction ended early for every remaining recipient. Its message holds the stage,
// reason and codes, plus the underlying network or TLS error if any; never reply text or addresses.
type Error struct {
	Result
	err error
}

func (e *Error) Error() string {
	s := fmt.Sprintf("lmtp: %s: %s", e.Stage, e.Reason)
	if e.Code != 0 {
		s += fmt.Sprintf(" (%d", e.Code)
		if !e.Enhanced.IsZero() {
			s += " " + e.Enhanced.String()
		}
		s += ")"
	}
	switch {
	case e.err == nil:
	case e.Reason == ReasonTLSVerify:
		// x509 messages quote the certificate's names, which the server chose.
		s += ": " + certProblem(e.err)
	case e.Reason == ReasonBody:
		// The body reader's text belongs to the caller, which decides what is safe to show.
		s += ": " + errBody.Error()
	default:
		s += ": " + e.err.Error()
	}
	return s
}

func (e *Error) Unwrap() error { return e.err }

// certProblem names a certificate failure without quoting the certificate.
func certProblem(err error) string {
	var host x509.HostnameError
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &host):
		return "certificate not valid for the server name"
	case errors.As(err, &authority):
		return "certificate signed by an unknown authority"
	case errors.As(err, &invalid):
		return "certificate invalid (" + invalidReason(invalid.Reason) + ")"
	}
	return "certificate verification failed"
}

var invalidReasons = map[x509.InvalidReason]string{
	x509.Expired:                       "expired or not yet valid",
	x509.NotAuthorizedToSign:           "CA not authorised",
	x509.CANotAuthorizedForThisName:    "CA not authorised",
	x509.CANotAuthorizedForExtKeyUsage: "CA not authorised",
	x509.IncompatibleUsage:             "incompatible key usage",
}

func invalidReason(r x509.InvalidReason) string {
	if s, ok := invalidReasons[r]; ok {
		return s
	}
	return "other"
}

// classify maps a non-success reply to an outcome (design §3.5). A 4xx is always temporary (invariant 4),
// whatever its enhanced code; quotaPerm applies only to a 5xx quota reply.
func classify(stage Stage, rp reply, quotaPerm bool) Result {
	r := Result{Stage: stage, Code: rp.code, Enhanced: rp.enh}
	switch rp.code / 100 {
	case 4:
		r.Outcome, r.Reason = Temporary, ReasonTempReply
		if rp.enh.Subject == 2 && rp.enh.Detail == 2 {
			r.Reason = ReasonQuota
		}
	case 5:
		r.Outcome, r.Reason = Permanent, permanentReason(stage, rp)
		if r.Reason == ReasonQuota && !quotaPerm {
			r.Outcome = Temporary
		}
	default:
		r.Outcome, r.Reason = Temporary, ReasonProtocol
	}
	return r
}

// permanentReason picks the reason for a 5xx: by enhanced code when there is one, else by the basic-code
// table.
func permanentReason(stage Stage, rp reply) Reason {
	if !rp.enh.IsZero() {
		switch {
		case rp.enh.Subject == 2 && rp.enh.Detail == 2:
			return ReasonQuota
		case rp.enh.Subject == 2 && rp.enh.Detail == 3:
			return ReasonTooLarge
		case rp.enh.Subject == 1 && rp.enh.Detail == 1:
			return ReasonRcptRejected
		}
		return ReasonRejected
	}
	switch {
	case rp.code == 552 && stage == StageMail:
		return ReasonTooLarge // RFC 1870 §6.1: SIZE over the limit.
	case rp.code == 552:
		return ReasonQuota // RFC 5321 §4.2.2: exceeded storage allocation.
	case stage == StageRcpt && (rp.code == 550 || rp.code == 551 || rp.code == 553):
		return ReasonRcptRejected
	}
	return ReasonRejected
}
