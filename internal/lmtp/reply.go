// SPDX-License-Identifier: MIT

package lmtp

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Reply limits (design §3.5). RFC 5321 §4.5.3.1.5 caps a reply line at 512 octets; the cap here is looser so
// that a long, harmless line doesn't fail delivery, but still bounds memory.
const (
	maxReplyLine  = 1024
	maxReplyLines = 64
)

// Protocol errors. They never include reply text.
var (
	errLineTooLong  = errors.New("lmtp: reply line too long")
	errTooManyLines = errors.New("lmtp: too many reply lines")
	errMalformed    = errors.New("lmtp: malformed reply")
	errCodeMismatch = errors.New("lmtp: reply lines disagree on the code")
)

// Enhanced is an RFC 3463 enhanced status code, class.subject.detail. The zero value means none.
type Enhanced struct{ Class, Subject, Detail uint16 }

// IsZero reports whether e is absent.
func (e Enhanced) IsZero() bool { return e == Enhanced{} }

// String returns "class.subject.detail", or "" for the zero value.
func (e Enhanced) String() string {
	if e.IsZero() {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", e.Class, e.Subject, e.Detail)
}

// reply is a parsed server reply. The text is dropped as it is read: Dovecot echoes addresses in it
// (design §5.2).
type reply struct {
	code int
	enh  Enhanced
}

// caps holds the LHLO capabilities the client uses.
type caps struct {
	size         bool
	sizeLimit    int64 // 0: no limit stated
	eightBitMIME bool
	smtpUTF8     bool
	enhanced     bool
	startTLS     bool
}

// readReply reads one reply, single or multiline. With wantEnh it takes an enhanced code from the first
// line. With c non-nil it parses the lines after the first as LHLO capabilities into c.
func readReply(r *bufio.Reader, wantEnh bool, c *caps) (reply, error) {
	var rp reply
	for n := 0; ; n++ {
		if n == maxReplyLines {
			return reply{}, errTooManyLines
		}
		line, err := readLine(r)
		if err != nil {
			return reply{}, err
		}
		code, text, last, err := parseLine(line)
		if err != nil {
			return reply{}, err
		}
		switch {
		case n == 0:
			rp.code = code
			if wantEnh {
				rp.enh = parseEnhanced(text, code)
			}
		case code != rp.code:
			return reply{}, errCodeMismatch
		case c != nil:
			c.add(text)
		}
		if last {
			return rp, nil
		}
	}
}

// readLine returns one line without its line ending. A line must end in LF; a CR before it is dropped.
func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return "", errLineTooLong
	case errors.Is(err, io.EOF):
		return "", io.ErrUnexpectedEOF
	case err != nil:
		return "", fmt.Errorf("lmtp: read: %w", err)
	}
	if len(line) > maxReplyLine {
		return "", errLineTooLong
	}
	s := string(line[:len(line)-1])
	return strings.TrimSuffix(s, "\r"), nil
}

// parseLine splits "ddd text", "ddd-text" or "ddd". last is false for a "-" continuation line.
func parseLine(line string) (code int, text string, last bool, err error) {
	if len(line) < 3 || line[0] < '2' || line[0] > '5' || !isDigit(line[1]) || !isDigit(line[2]) {
		return 0, "", false, errMalformed
	}
	code = int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
	if len(line) == 3 {
		return code, "", true, nil
	}
	switch line[3] {
	case ' ':
		return code, line[4:], true, nil
	case '-':
		return code, line[4:], false, nil
	default:
		return 0, "", false, errMalformed
	}
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// parseEnhanced reads a leading "class.subject.detail" (RFC 3463 §2: class 2, 4 or 5, subject and detail of
// one to three digits, the class matching the basic code). Anything else returns the zero Enhanced.
func parseEnhanced(text string, code int) Enhanced {
	word, _, _ := strings.Cut(text, " ")
	parts := strings.Split(word, ".")
	if len(parts) != 3 {
		return Enhanced{}
	}
	var v [3]uint16
	for i, p := range parts {
		if p == "" || len(p) > 3 {
			return Enhanced{}
		}
		for j := range len(p) {
			if !isDigit(p[j]) {
				return Enhanced{}
			}
			v[i] = v[i]*10 + uint16(p[j]-'0')
		}
	}
	if len(parts[0]) != 1 || int(v[0]) != code/100 {
		return Enhanced{}
	}
	return Enhanced{Class: v[0], Subject: v[1], Detail: v[2]}
}

// add records one LHLO capability line ("KEYWORD [params]"). Unknown keywords are ignored.
func (c *caps) add(line string) {
	keyword, param, _ := strings.Cut(line, " ")
	switch strings.ToUpper(keyword) {
	case "SIZE":
		c.size = true
		// RFC 1870: an optional limit, where 0 means none. An unreadable limit is treated as none: the
		// server enforces its own limit anyway, and the declared size is never exceeded.
		if n, err := strconv.ParseInt(strings.TrimSpace(param), 10, 64); err == nil && n > 0 {
			c.sizeLimit = n
		}
	case "8BITMIME":
		c.eightBitMIME = true
	case "SMTPUTF8":
		c.smtpUTF8 = true
	case "ENHANCEDSTATUSCODES":
		c.enhanced = true
	case "STARTTLS":
		c.startTLS = true
	}
}
