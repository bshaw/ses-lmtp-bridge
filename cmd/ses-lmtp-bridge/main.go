// SPDX-License-Identifier: MIT

// Command ses-lmtp-bridge delivers Amazon SES inbound mail to an LMTP server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/bshaw/ses-lmtp-bridge/internal/config"
	"github.com/bshaw/ses-lmtp-bridge/internal/obs"
)

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version string

// Exit codes.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	// SIGTERM starts the shutdown of design §3.11; SIGINT does the same for an interactive run. Once it has
	// started, a second signal kills the process, which is no worse than a crash (design §3.6).
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	context.AfterFunc(ctx, stop)
	code := run(ctx, os.Args[1:], env{stdout: os.Stdout, stderr: os.Stderr, source: config.OS(), open: openAWS})
	stop()
	os.Exit(code)
}

// env is what run reads and writes, so tests can replace it.
type env struct {
	stdout, stderr io.Writer
	source         config.Source
	open           opener
	// serveHTTP serves the metrics and health endpoints; nil is obs.Serve.
	serveHTTP func(context.Context, net.Listener, http.Handler, *obs.Logger) error
}

// run parses args and returns the process exit code.
func run(ctx context.Context, args []string, e env) int {
	fs := flag.NewFlagSet("ses-lmtp-bridge", flag.ContinueOnError)
	fs.SetOutput(e.stderr) // parse errors
	fs.Usage = func() {}   // usage is printed below, to the right stream
	showVersion := fs.Bool("version", false, "print the version and exit")
	checkConfig := fs.Bool("check-config", false, "validate the configuration and the queues, then exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			// Asked for, so it goes to stdout (`--help | less` works).
			printUsage(fs, e.stdout)
			return exitOK
		}
		printUsage(fs, e.stderr)
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(e.stderr, "ses-lmtp-bridge: unexpected argument %q\n", fs.Arg(0))
		printUsage(fs, e.stderr)
		return exitUsage
	}
	if *showVersion {
		fmt.Fprintln(e.stdout, "ses-lmtp-bridge", buildVersion())
		return exitOK
	}
	cfg, err := config.Load(e.source)
	if err != nil {
		// config's errors name settings and cite the map file by line, never quoting a value (design §4).
		for line := range strings.SplitSeq(err.Error(), "\n") {
			fmt.Fprintln(e.stderr, "ses-lmtp-bridge:", line)
		}
		return exitError
	}
	if *checkConfig {
		return checkAWS(ctx, cfg, e)
	}
	return serve(ctx, cfg, e)
}

// checkAWS finishes --check-config: it connects to AWS as start-up does, which runs the retention checks of
// design §3.10 on both queues, and logs their outcome. Nothing is received.
func checkAWS(ctx context.Context, cfg *config.Config, e env) int {
	log := obs.NewLogger(e.stderr, cfg.LogLevel)
	be, err := e.open(ctx, cfg, nil)
	if err != nil {
		if ctx.Err() != nil {
			// A signal: the checks didn't finish, which isn't an AWS failure.
			log.Info(ctx, "stopped before the checks finished")
			return exitError
		}
		logOpenError(ctx, log, err)
		return exitError
	}
	reportRetention(ctx, log, be.retention, nil)
	fmt.Fprintln(e.stdout, "ses-lmtp-bridge: the configuration and both queues pass the checks")
	return exitOK
}

func printUsage(fs *flag.FlagSet, w io.Writer) {
	fmt.Fprintf(w, "Usage of %s:\n", fs.Name())
	fs.SetOutput(w)
	fs.PrintDefaults()
	fmt.Fprintln(w, "\nEnvironment (an empty variable is the same as an unset one):")
	for _, s := range config.Settings() {
		fmt.Fprintf(w, "  %s", s.Name)
		switch {
		case s.Required:
			fmt.Fprint(w, " (required)")
		case s.Default != "":
			fmt.Fprintf(w, " (default %s)", s.Default)
		}
		fmt.Fprintf(w, "\n    \t%s\n", s.Doc)
	}
}

// buildVersion returns the stamped version, or else the module version Go recorded, or else "devel".
func buildVersion() string {
	bi, ok := debug.ReadBuildInfo()
	return pickVersion(version, bi, ok)
}

func pickVersion(stamped string, bi *debug.BuildInfo, ok bool) string {
	if stamped != "" {
		return stamped
	}
	if ok && bi != nil && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "devel"
}

// metricVersion is the version for the build-info metric, whose label values must be tokens (design §7):
// semver build metadata ("+dirty") is cut off, and anything else outside the token charset is exported as
// "invalid" by obs.
func metricVersion(v string) string {
	v, _, _ = strings.Cut(v, "+")
	return v
}

// goVersion is the toolchain version, for the build-info metric.
func goVersion() string { return runtime.Version() }
