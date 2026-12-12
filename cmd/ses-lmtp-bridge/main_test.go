// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"runtime/debug"
	"strings"
	"testing"
)

const usage = "Usage of ses-lmtp-bridge:\n  -version\n    \tprint the version and exit\n"

func TestRun(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		args         []string
		wantCode     int
		checkVersion bool   // stdout is one version line (checkVersionLine), not wantStdout
		wantStdout   string // exact
		wantStderr   string // exact
	}{
		{name: "version", args: []string{"--version"}, wantCode: exitOK, checkVersion: true},
		{name: "help", args: []string{"--help"}, wantCode: exitOK, wantStdout: usage},
		{name: "short help", args: []string{"-h"}, wantCode: exitOK, wantStdout: usage},
		{
			name: "unknown flag", args: []string{"--nope"}, wantCode: exitUsage,
			wantStderr: "flag provided but not defined: -nope\n" + usage,
		},
		{
			name: "positional argument", args: []string{"serve"}, wantCode: exitUsage,
			wantStderr: "ses-lmtp-bridge: unexpected argument \"serve\"\n" + usage,
		},
		{
			name: "no arguments", args: nil, wantCode: exitError,
			wantStderr: "ses-lmtp-bridge: the bridge is not implemented yet\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if tt.checkVersion {
				checkVersionLine(t, stdout.String())
			} else if got := stdout.String(); got != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", got, tt.wantStdout)
			}
			if got := stderr.String(); got != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", got, tt.wantStderr)
			}
		})
	}
}

// checkVersionLine checks for one line, "ses-lmtp-bridge <version>", where the version is
// whatever buildVersion reports (TestPickVersion covers how it is chosen) and is a single word.
func checkVersionLine(t *testing.T, got string) {
	t.Helper()
	if want := "ses-lmtp-bridge " + buildVersion() + "\n"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if fields := strings.Fields(got); len(fields) != 2 || strings.Count(got, "\n") != 1 {
		t.Errorf("stdout = %q, want the program name and a version without spaces, on one line", got)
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
