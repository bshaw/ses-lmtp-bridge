// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"runtime/debug"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // prefix; empty means stdout must be empty
		wantStderr string
		exactErr   bool // wantStderr must match exactly
	}{
		{name: "version", args: []string{"--version"}, wantCode: exitOK, wantStdout: "ses-lmtp-bridge "},
		{name: "help", args: []string{"--help"}, wantCode: exitOK, wantStdout: "Usage of ses-lmtp-bridge:\n  -version"},
		{name: "short help", args: []string{"-h"}, wantCode: exitOK, wantStdout: "Usage of ses-lmtp-bridge:\n  -version"},
		{
			name: "unknown flag", args: []string{"--nope"}, wantCode: exitUsage,
			wantStderr: "flag provided but not defined: -nope\nUsage of ses-lmtp-bridge:\n  -version",
		},
		{
			name: "positional argument", args: []string{"serve"}, wantCode: exitUsage,
			wantStderr: "unexpected argument \"serve\"\nUsage of ses-lmtp-bridge:\n  -version",
		},
		{
			name: "no arguments", args: nil, wantCode: exitError,
			wantStderr: "ses-lmtp-bridge: the bridge is not implemented yet\n", exactErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run(tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			got := stdout.String()
			if tt.wantStdout == "" && got != "" {
				t.Errorf("stdout = %q, want it empty", got)
			}
			if tt.wantStdout != "" && (!strings.HasPrefix(got, tt.wantStdout) || !strings.HasSuffix(got, "\n") ||
				len(strings.TrimSpace(strings.TrimPrefix(got, tt.wantStdout))) == 0) {
				t.Errorf("stdout = %q, want %q followed by a version and a newline", got, tt.wantStdout)
			}
			if got := stderr.String(); !strings.Contains(got, tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", got, tt.wantStderr)
			}
			if (tt.exactErr || tt.wantStderr == "") && stderr.String() != tt.wantStderr {
				t.Errorf("stderr = %q, want exactly %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestPickVersion(t *testing.T) {
	t.Parallel()
	info := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	tests := []struct {
		name    string
		stamped string
		bi      *debug.BuildInfo
		ok      bool
		want    string
	}{
		{name: "stamped wins", stamped: "v9.8.7", bi: info("v1.2.3"), ok: true, want: "v9.8.7"},
		{name: "no build info", ok: false, want: "devel"},
		{name: "nil build info", bi: nil, ok: true, want: "devel"},
		{name: "empty module version", bi: info(""), ok: true, want: "devel"},
		{name: "devel module version", bi: info("(devel)"), ok: true, want: "devel"},
		{name: "module version", bi: info("v1.2.3"), ok: true, want: "v1.2.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := pickVersion(tt.stamped, tt.bi, tt.ok); got != tt.want {
				t.Errorf("pickVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}
