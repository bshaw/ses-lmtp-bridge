// SPDX-License-Identifier: MIT

// Package obs is the bridge's only way out to an operator (design §5.2, §7): the JSON logger, the metrics
// registry and the HTTP endpoints. It's the one package lint lets log or write to the process streams, so
// everything here is built to make a privacy leak hard to write: the logger takes no strings it hasn't
// checked, no errors and no arbitrary values, and metric labels take only values declared up front.
package obs

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/bshaw/ses-lmtp-bridge/internal/config"
)

// Msg is a log message. Write it as a constant: a string variable needs an explicit conversion, which
// reviewers reject. As a backstop, a message holding anything but ASCII letters, digits, spaces and
// ".,:;()'_-" is logged as Invalid.
type Msg string

// Key is an attribute key, a constant like Msg.
type Key string

// Attr is one log attribute. Only this package's constructors make one, so a value is always an integer,
// a duration, a time, a flag or a checked token.
type Attr struct{ a slog.Attr }

// Invalid replaces a token that fails the check in Token.
const Invalid = "[invalid]"

// maxToken is the longest token logged as written.
const maxToken = 128

// Token returns a string attribute whose value may contain only ASCII letters, digits, '.', '_' and '-',
// at most 128 bytes; any other value is logged as Invalid. That covers what design §5.2 lets the bridge log
// as text (SES and SQS message IDs, AWS error codes and request IDs, reason and error classes, stages, TLS
// group names) and keeps out anything with '@', spaces, quotes, slashes or colons: a whole address, a reply
// line, a URL or an ARN. Parts of an address (a local part, a domain, a mailbox name) still pass, so pass only
// IDs, codes and classes; the pipeline canary test (§5.2) is what catches a token-shaped leak.
func Token(k Key, v string) Attr {
	if !isToken(v) {
		v = Invalid
	}
	return Attr{slog.String(string(k), v)}
}

func isToken(s string) bool {
	if s == "" || len(s) > maxToken {
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isMsg(s string) bool {
	if s == "" || len(s) > 2*maxToken {
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(" .,:;()'_-", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// Int returns an integer attribute.
func Int(k Key, v int64) Attr { return Attr{slog.Int64(string(k), v)} }

// Uint returns an unsigned integer attribute.
func Uint(k Key, v uint64) Attr { return Attr{slog.Uint64(string(k), v)} }

// Bool returns a flag attribute.
func Bool(k Key, v bool) Attr { return Attr{slog.Bool(string(k), v)} }

// Duration returns a duration attribute, logged in nanoseconds.
func Duration(k Key, v time.Duration) Attr { return Attr{slog.Duration(string(k), v)} }

// Time returns a time attribute, logged as RFC 3339 with nanoseconds.
func Time(k Key, v time.Time) Attr { return Attr{slog.Time(string(k), v)} }

// Logger writes JSON lines, one per call. A nil *Logger discards everything.
type Logger struct{ l *slog.Logger }

// NewLogger returns a logger that writes to w at level and above. An unset level means info.
func NewLogger(w io.Writer, level config.LogLevel) *Logger {
	return &Logger{slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slogLevel(level)}))}
}

func slogLevel(l config.LogLevel) slog.Level {
	switch l {
	case config.LevelDebug:
		return slog.LevelDebug
	case config.LevelWarn:
		return slog.LevelWarn
	case config.LevelError:
		return slog.LevelError
	case config.LevelInfo:
		return slog.LevelInfo
	default:
		return slog.LevelInfo
	}
}

// With returns a logger that adds attrs to every line.
func (l *Logger) With(attrs ...Attr) *Logger {
	if l == nil {
		return nil
	}
	args := make([]any, len(attrs))
	for i, a := range attrs {
		args[i] = a.a
	}
	return &Logger{l.l.With(args...)}
}

// Debug logs at debug level.
func (l *Logger) Debug(ctx context.Context, msg Msg, attrs ...Attr) {
	l.log(ctx, slog.LevelDebug, msg, attrs)
}

// Info logs at info level.
func (l *Logger) Info(ctx context.Context, msg Msg, attrs ...Attr) {
	l.log(ctx, slog.LevelInfo, msg, attrs)
}

// Warn logs at warn level.
func (l *Logger) Warn(ctx context.Context, msg Msg, attrs ...Attr) {
	l.log(ctx, slog.LevelWarn, msg, attrs)
}

// Error logs at error level.
func (l *Logger) Error(ctx context.Context, msg Msg, attrs ...Attr) {
	l.log(ctx, slog.LevelError, msg, attrs)
}

func (l *Logger) log(ctx context.Context, level slog.Level, msg Msg, attrs []Attr) {
	if l == nil || !l.l.Enabled(ctx, level) {
		return
	}
	if !isMsg(string(msg)) {
		msg = Invalid
	}
	as := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		as[i] = a.a
	}
	l.l.LogAttrs(ctx, level, string(msg), as...)
}
