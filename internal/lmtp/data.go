// SPDX-License-Identifier: MIT

package lmtp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
)

var crlf = []byte("\r\n")

// dataWriter turns opaque message bytes into an RFC 5321 DATA payload (design §3.5): bare LF and bare CR
// become CRLF, a '.' starting a line is doubled, and a missing final CRLF is added by finish. Everything
// else (NUL, 8-bit bytes, long lines) passes through.
//
// It counts the bytes it would send after CRLF conversion, excluding dot-stuffing (RFC 1870 §5), and never
// sends a byte past limit: once the next piece would cross it, over is set and nothing more is written,
// but counting goes on so that the caller can measure the exact size.
type dataWriter struct {
	w         *bufio.Writer
	limit     int64
	sent      int64 // counted bytes, whether or not they were written
	over      bool
	lineStart bool
	cr        bool // the last byte seen was a CR, not yet known to be part of CRLF
	err       error
}

func newDataWriter(w *bufio.Writer, limit int64) *dataWriter {
	return &dataWriter{w: w, limit: limit, lineStart: true}
}

// Write processes p. It returns an error only when writing to the connection failed; crossing the limit is
// reported through over.
func (d *dataWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && d.err == nil {
		if d.cr {
			d.cr = false
			d.newline()
			if p[0] == '\n' {
				p = p[1:]
				continue
			}
		}
		if d.lineStart && p[0] == '.' {
			d.put([]byte{'.'}, false)
		}
		i := bytes.IndexAny(p, "\r\n")
		if i < 0 {
			d.text(p)
			break
		}
		d.text(p[:i])
		if p[i] == '\n' {
			d.newline()
		} else {
			d.cr = true
		}
		p = p[i+1:]
	}
	return n, d.err
}

// finish ends the payload with CRLF unless it already ends with one (an empty payload stays empty).
func (d *dataWriter) finish() error {
	if d.cr {
		d.cr = false
		d.newline()
	}
	if !d.lineStart {
		d.newline()
	}
	return d.err
}

// header adds a complete header line, which must end in CRLF and not start with '.'.
func (d *dataWriter) header(line []byte) {
	d.put(line, true)
	d.lineStart = true
}

func (d *dataWriter) text(p []byte) {
	if len(p) > 0 {
		d.put(p, true)
		d.lineStart = false
	}
}

func (d *dataWriter) newline() {
	d.put(crlf, true)
	d.lineStart = true
}

// put writes p, counting it when counted is set (everything but stuffing dots).
func (d *dataWriter) put(p []byte, counted bool) {
	if counted {
		d.sent += int64(len(p))
		if d.sent > d.limit {
			d.over = true
		}
	}
	if d.over || d.err != nil {
		return
	}
	if _, err := d.w.Write(p); err != nil {
		d.err = fmt.Errorf("lmtp: write data: %w", err)
	}
}

// errBody marks a failure reading the message body, as opposed to writing to the server.
var errBody = errors.New("lmtp: reading the message body")

// copyBody streams r into d until io.EOF. It keeps reading after d goes over its limit, to measure the size,
// and stops at the first write or read error, or once ctx has ended. A read error is wrapped in errBody.
func copyBody(ctx context.Context, d *dataWriter, r io.Reader) error {
	buf := make([]byte, 32<<10)
	for {
		if ctx.Err() != nil {
			return fmt.Errorf("lmtp: body: %w", context.Cause(ctx))
		}
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := d.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		// Only a bare io.EOF ends the body cleanly (design §3.6): a wrapped EOF, from a failed checksum or a
		// truncated stream, is a read error.
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: %w", errBody, err)
		}
	}
}
