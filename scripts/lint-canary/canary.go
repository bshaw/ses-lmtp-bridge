// SPDX-License-Identifier: MIT

// Package canary is a positive control for the forbidigo rules in .golangci.yml: every line marked
// "want forbidigo" must be reported, and nothing else (scripts/lint-policy). It is never built.
package canary

import (
	"fmt"
	"log"
	"log/slog"
	"log/syslog"
	"os"
	"runtime/debug"
	"syscall"
)

// Banned uses every call the privacy rules forbid outside internal/obs, one per marked line, so a
// rule that stops firing can't hide behind another report on the same line.
func Banned() {
	fmt.Print("x")                // want forbidigo
	fmt.Printf("%d", 1)           // want forbidigo
	fmt.Println("x")              // want forbidigo
	print("x")                    // want forbidigo
	println("x")                  // want forbidigo
	_ = os.Stdout                 // want forbidigo
	_ = os.Stderr                 // want forbidigo
	_ = os.NewFile                // want forbidigo
	_ = syscall.Write             // want forbidigo
	debug.PrintStack()            // want forbidigo
	_ = debug.WriteHeapDump       // want forbidigo
	log.Print("x")                // want forbidigo
	_ = syslog.Dial               // want forbidigo
	slog.Info("x")                // want forbidigo
	_ = slog.ErrorContext         // want forbidigo
	logger := slog.Default()      // want forbidigo
	logger.Info("x")              // want forbidigo
	_ = slog.String               // want forbidigo
	_ = slog.Any                  // want forbidigo
	_ = slog.New                  // want forbidigo
	_ = slog.NewJSONHandler       // want forbidigo
	_ = slog.SetDefault           // want forbidigo
	_, _ = fmt.Fprintln(nil, "x") // allowed: an io.Writer that isn't a process stream
	_ = fmt.Sprint("x")           // allowed
}

// redacted shows the slog names a LogValue implementation may use outside internal/obs.
type redacted struct{}

// LogValue is allowed.
func (redacted) LogValue() slog.Value { return slog.StringValue("addr#3") }

var _ slog.LogValuer = redacted{}
