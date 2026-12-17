// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"io"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/config"
)

// usagePrefix is how usage starts; the environment settings follow (TestUsageSettings).
const usagePrefix = "Usage of ses-lmtp-bridge:\n  -check-config\n    \tvalidate the configuration and exit\n" +
	"  -version\n    \tprint the version and exit\n\nEnvironment"

func TestRun(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		args         []string
		env          map[string]string // nil: a valid configuration
		wantCode     int
		checkVersion bool   // stdout is one version line (checkVersionLine), not wantStdout
		wantStdout   string // exact, or a prefix when it ends in "Environment"
		wantStderr   string // exact, or a prefix when it ends in "Environment"
	}{
		{name: "version", args: []string{"--version"}, wantCode: exitOK, checkVersion: true},
		{
			name: "version ignores config", args: []string{"--version"}, env: map[string]string{}, wantCode: exitOK,
			checkVersion: true,
		},
		{name: "help", args: []string{"--help"}, wantCode: exitOK, wantStdout: usagePrefix},
		{name: "short help", args: []string{"-h"}, wantCode: exitOK, wantStdout: usagePrefix},
		{
			name: "unknown flag", args: []string{"--nope"}, wantCode: exitUsage,
			wantStderr: "flag provided but not defined: -nope\n" + usagePrefix,
		},
		{
			name: "positional argument", args: []string{"serve"}, wantCode: exitUsage,
			wantStderr: "ses-lmtp-bridge: unexpected argument \"serve\"\n" + usagePrefix,
		},
		{
			name: "check config", args: []string{"--check-config"}, wantCode: exitOK,
			wantStdout: "ses-lmtp-bridge: the settings and mailbox map are valid; AWS isn't checked yet\n",
		},
		{
			name: "invalid config", args: []string{"--check-config"}, wantCode: exitError,
			env: map[string]string{"CONCURRENCY": "alice@example.com"},
			wantStderr: "ses-lmtp-bridge: config: SQS_QUEUE_URL is required\n" +
				"ses-lmtp-bridge: config: DLQ_URL is required\n" +
				"ses-lmtp-bridge: config: S3_LIFECYCLE_DAYS is required\n" +
				"ses-lmtp-bridge: config: CONCURRENCY must be a whole number\n" +
				"ses-lmtp-bridge: config: CONFIG_FILE is required\n" +
				"ses-lmtp-bridge: config: LMTP_ADDR is required\n",
		},
		{
			name: "invalid config without flags", args: nil, wantCode: exitError, env: map[string]string{},
			wantStderr: "ses-lmtp-bridge: config: SQS_QUEUE_URL is required\n" +
				"ses-lmtp-bridge: config: DLQ_URL is required\n" +
				"ses-lmtp-bridge: config: S3_LIFECYCLE_DAYS is required\n" +
				"ses-lmtp-bridge: config: CONFIG_FILE is required\n" +
				"ses-lmtp-bridge: config: LMTP_ADDR is required\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			src := validSource(nil)
			if tt.env != nil {
				src = testSource(tt.env)
			}
			e := env{stdout: &stdout, stderr: &stderr, source: src, open: failOpen(t)}
			if code := run(t.Context(), tt.args, e); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if tt.checkVersion {
				checkVersionLine(t, stdout.String())
			} else {
				checkOutput(t, "stdout", stdout.String(), tt.wantStdout)
			}
			checkOutput(t, "stderr", stderr.String(), tt.wantStderr)
		})
	}
}

func checkOutput(t *testing.T, name, got, want string) {
	t.Helper()
	if strings.HasSuffix(want, "Environment") {
		if !strings.HasPrefix(got, want) {
			t.Errorf("%s = %q, want prefix %q", name, got, want)
		}
		return
	}
	if got != want {
		t.Errorf("%s = %q, want %q", name, got, want)
	}
}

// TestUsageSettings checks that --help lists every setting with its default and documentation.
func TestUsageSettings(t *testing.T) {
	t.Parallel()
	var stdout bytes.Buffer
	if code := run(t.Context(), []string{"--help"}, env{stdout: &stdout, stderr: io.Discard}); code != exitOK {
		t.Fatalf("exit code = %d", code)
	}
	got := stdout.String()
	for _, s := range config.Settings() {
		want := "\n  " + s.Name + "\n    \t" + s.Doc + "\n"
		if s.Default != "" {
			want = "\n  " + s.Name + " (default " + s.Default + ")\n    \t" + s.Doc + "\n"
		}
		if !strings.Contains(got, want) {
			t.Errorf("usage lacks %q", want)
		}
	}
}

func TestMetricVersion(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"v1.2.3": "v1.2.3", "devel": "devel", "v0.0.0-20261217120000-0123456789ab+dirty": "v0.0.0-20261217120000-0123456789ab",
	} {
		if got := metricVersion(in); got != want {
			t.Errorf("metricVersion(%q) = %q, want %q", in, got, want)
		}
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
