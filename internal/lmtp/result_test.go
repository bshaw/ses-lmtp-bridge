// SPDX-License-Identifier: MIT

package lmtp

import (
	"errors"
	"testing"
)

// TestClassify is the hand-written classification table (design §3.5, §10).
func TestClassify(t *testing.T) {
	t.Parallel()
	none := Enhanced{}
	tests := []struct {
		stage     Stage
		code      int
		enh       Enhanced
		quotaPerm bool
		outcome   Outcome
		reason    Reason
	}{
		{StageDot, 421, Enhanced{4, 3, 2}, false, Temporary, ReasonTempReply},
		{StageDot, 450, none, false, Temporary, ReasonTempReply},
		{StageDot, 452, Enhanced{4, 2, 2}, false, Temporary, ReasonQuota},
		{StageDot, 452, Enhanced{4, 2, 2}, true, Temporary, ReasonQuota},
		{StageDot, 452, none, true, Temporary, ReasonTempReply},
		{StageDot, 451, Enhanced{4, 2, 3}, false, Temporary, ReasonTempReply}, // a 4xx is never permanent
		{StageDot, 450, Enhanced{4, 1, 1}, false, Temporary, ReasonTempReply},
		{StageDot, 552, Enhanced{5, 2, 2}, false, Temporary, ReasonQuota},
		{StageDot, 552, Enhanced{5, 2, 2}, true, Permanent, ReasonQuota},
		{StageRcpt, 550, Enhanced{5, 2, 2}, false, Temporary, ReasonQuota},
		{StageDot, 552, Enhanced{5, 2, 3}, false, Permanent, ReasonTooLarge},
		{StageMail, 552, Enhanced{5, 2, 3}, false, Permanent, ReasonTooLarge},
		{StageMail, 552, Enhanced{5, 2, 2}, false, Temporary, ReasonQuota},
		{StageRcpt, 550, Enhanced{5, 1, 1}, false, Permanent, ReasonRcptRejected},
		{StageDot, 550, Enhanced{5, 1, 1}, false, Permanent, ReasonRcptRejected},
		{StageRcpt, 550, Enhanced{5, 7, 1}, false, Permanent, ReasonRejected},
		{StageRcpt, 550, Enhanced{5, 1, 2}, false, Permanent, ReasonRejected},
		{StageRcpt, 550, Enhanced{5, 2, 1}, false, Permanent, ReasonRejected},
		{StageDot, 554, Enhanced{5, 6, 0}, false, Permanent, ReasonRejected},
		// Basic codes (no ENHANCEDSTATUSCODES).
		{StageMail, 552, none, false, Permanent, ReasonTooLarge},
		{StageMail, 552, none, true, Permanent, ReasonTooLarge},
		{StageRcpt, 552, none, false, Temporary, ReasonQuota},
		{StageDot, 552, none, true, Permanent, ReasonQuota},
		{StageRcpt, 550, none, false, Permanent, ReasonRcptRejected},
		{StageRcpt, 551, none, false, Permanent, ReasonRcptRejected},
		{StageRcpt, 553, none, false, Permanent, ReasonRcptRejected},
		{StageRcpt, 554, none, false, Permanent, ReasonRejected},
		{StageMail, 550, none, false, Permanent, ReasonRejected},
		{StageDot, 550, none, false, Permanent, ReasonRejected},
		{StageMail, 553, none, false, Permanent, ReasonRejected},
		// Not a failure code at all: a protocol error.
		{StageRcpt, 354, none, false, Temporary, ReasonProtocol},
		{StageData, 250, Enhanced{2, 0, 0}, false, Temporary, ReasonProtocol},
	}
	for _, tc := range tests {
		got := classify(tc.stage, reply{code: tc.code, enh: tc.enh}, tc.quotaPerm)
		want := Result{Outcome: tc.outcome, Reason: tc.reason, Stage: tc.stage, Code: tc.code, Enhanced: tc.enh}
		if got != want {
			t.Errorf("classify(%v, %d %v, quotaPerm %v) = %+v, want %+v", tc.stage, tc.code, tc.enh, tc.quotaPerm,
				got, want)
		}
	}
}

func TestStrings(t *testing.T) {
	t.Parallel()
	for v, want := range map[interface{ String() string }]string{
		Temporary: "temp_failed", Delivered: "delivered", Permanent: "perm_failed", Outcome(9): "outcome(9)",
		ReasonNone: "none", ReasonAborted: "aborted", ReasonSMTPUTF8: "smtputf8_unsupported", Reason(99): "reason(99)",
		StageNone: "none", StageDot: "dot", Stage(99): "stage(99)",
		Enhanced{}: "", Enhanced{5, 1, 1}: "5.1.1",
	} {
		if got := v.String(); got != want {
			t.Errorf("%#v.String() = %q, want %q", v, got, want)
		}
	}
	for r := range Reason(len(reasonNames)) {
		if reasonNames[r] == "" {
			t.Errorf("reason %d has no name", r)
		}
	}
	for s := range Stage(len(stageNames)) {
		if stageNames[s] == "" {
			t.Errorf("stage %d has no name", s)
		}
	}
}

func TestErrorMessage(t *testing.T) {
	t.Parallel()
	errNet := errors.New("reset")
	tests := []struct {
		e    *Error
		want string
	}{
		{&Error{Reason: ReasonConnection, Stage: StageConnect, err: errNet}, "lmtp: connect: connection: reset"},
		{&Error{Reason: ReasonSession, Stage: StageGreeting, Code: 554}, "lmtp: greeting: session (554)"},
		{
			&Error{Reason: ReasonRejected, Stage: StageMail, Code: 550, Enhanced: Enhanced{5, 7, 1}},
			"lmtp: mail: lmtp_rejected (550 5.7.1)",
		},
	}
	for _, tc := range tests {
		if got := tc.e.Error(); got != tc.want {
			t.Errorf("Error() = %q, want %q", got, tc.want)
		}
	}
	if !errors.Is(tests[0].e, errNet) {
		t.Error("Unwrap")
	}
}
