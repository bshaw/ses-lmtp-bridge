// SPDX-License-Identifier: MIT

// Command ses-lmtp-bridge delivers Amazon SES inbound mail to an LMTP server.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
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
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run parses args and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ses-lmtp-bridge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ses-lmtp-bridge: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return exitUsage
	}
	if *showVersion {
		fmt.Fprintln(stdout, "ses-lmtp-bridge", buildVersion())
		return exitOK
	}
	fmt.Fprintln(stderr, "ses-lmtp-bridge: the bridge is not implemented yet")
	return exitError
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
