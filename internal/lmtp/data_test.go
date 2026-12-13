// SPDX-License-Identifier: MIT

package lmtp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// stuff runs dataWriter over in, fed in chunks of n bytes, and returns what it wrote and counted.
func stuff(t *testing.T, in string, n int, limit int64) (string, *dataWriter) {
	t.Helper()
	var out bytes.Buffer
	w := bufio.NewWriter(&out)
	d := newDataWriter(w, limit)
	for p := in; p != ""; {
		k := min(n, len(p))
		if _, err := d.Write([]byte(p[:k])); err != nil {
			t.Fatal(err)
		}
		p = p[k:]
	}
	if err := d.finish(); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	return out.String(), d
}

// TestDataWriter covers §9 cases 15 and 16: CRLF normalisation, dot-stuffing, the final CRLF, and opaque
// bytes passing through.
func TestDataWriter(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"", ""},
		{"a", "a\r\n"},
		{"a\r\n", "a\r\n"},
		{"a\n", "a\r\n"},
		{"a\r", "a\r\n"},
		{"a\rb", "a\r\nb\r\n"},
		{"a\r\r\n", "a\r\n\r\n"},
		{"a\n\rb", "a\r\n\r\nb\r\n"},
		{"\n\n", "\r\n\r\n"},
		{".", "..\r\n"},
		{".\r\n", "..\r\n"},
		{"..\n", "...\r\n"},
		{"a\n.\nb", "a\r\n..\r\nb\r\n"},
		{"a\r.b", "a\r\n..b\r\n"},
		{"a.b\n.c", "a.b\r\n..c\r\n"},
		{"\x00\xff\x80\n", "\x00\xff\x80\r\n"},
		{strings.Repeat("x", 5000), strings.Repeat("x", 5000) + "\r\n"},
	}
	for _, tc := range tests {
		for _, n := range []int{1, 2, 3, 1 << 20} {
			got, d := stuff(t, tc.in, n, 1<<20)
			if got != tc.want {
				t.Errorf("chunk %d: %q -> %q, want %q", n, tc.in, got, tc.want)
			}
			if d.sent != int64(len(unstuff(tc.want))) || d.over {
				t.Errorf("chunk %d: %q counted %d, over %v", n, tc.in, d.sent, d.over)
			}
		}
	}
}

// unstuff removes dot-stuffing from a DATA payload.
func unstuff(s string) string {
	lines := strings.SplitAfter(s, "\r\n")
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(l, ".")
	}
	return strings.Join(lines, "")
}

// reference is a naive, byte-at-a-time model of the conversion (differential check).
func reference(in string) string {
	var b strings.Builder
	lineStart := true
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch c {
		case '\r':
			if i+1 < len(in) && in[i+1] == '\n' {
				i++
			}
			b.WriteString("\r\n")
			lineStart = true
			continue
		case '\n':
			b.WriteString("\r\n")
			lineStart = true
			continue
		case '.':
			if lineStart {
				b.WriteByte('.')
			}
		}
		b.WriteByte(c)
		lineStart = false
	}
	if !lineStart {
		b.WriteString("\r\n")
	}
	return b.String()
}

func TestDataWriterLimit(t *testing.T) {
	t.Parallel()
	in := "ab\n.c\nd" // 11 bytes counted: "ab\r\n.c\r\nd\r\n"; 12 on the wire with the stuffed dot
	for limit := range int64(11) {
		out, d := stuff(t, in, 1, limit)
		if !d.over || d.sent != 11 {
			t.Errorf("limit %d: over %v, sent %d", limit, d.over, d.sent)
		}
		if n := int64(len(unstuff(out))); n > limit {
			t.Errorf("limit %d: wrote %d counted bytes: %q", limit, n, out)
		}
	}
	if out, d := stuff(t, in, 1, 11); d.over || out != "ab\r\n..c\r\nd\r\n" {
		t.Errorf("limit 11: over %v, %q", d.over, out)
	}
}

func TestDataWriterHeader(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	w := bufio.NewWriter(&out)
	d := newDataWriter(w, 100)
	d.header([]byte("X-A: 1\r\n"))
	if _, err := d.Write([]byte(".x")); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.finish(), w.Flush()); err != nil {
		t.Fatal(err)
	}
	if out.String() != "X-A: 1\r\n..x\r\n" || d.sent != 12 {
		t.Errorf("%q, sent %d", out.String(), d.sent)
	}
}

type failWriter struct{}

var errWrite = errors.New("broken pipe")

func (failWriter) Write([]byte) (int, error) { return 0, errWrite }

func TestDataWriterWriteError(t *testing.T) {
	t.Parallel()
	d := newDataWriter(bufio.NewWriterSize(failWriter{}, 16), 1<<20)
	err := copyBody(t.Context(), d, strings.NewReader(strings.Repeat("x\n", 100)))
	if !errors.Is(err, errWrite) || errors.Is(err, errBody) {
		t.Errorf("err = %v", err)
	}
	if !errors.Is(d.finish(), errWrite) {
		t.Error("finish after a write error succeeded")
	}
}

func TestCopyBody(t *testing.T) {
	t.Parallel()
	errRead := errors.New("reset")
	tests := []struct {
		r    io.Reader
		want error
	}{
		{strings.NewReader("abc"), nil},
		{iotest.DataErrReader(strings.NewReader("abc")), nil},
		{iotest.OneByteReader(strings.NewReader("abc")), nil},
		{iotest.TimeoutReader(strings.NewReader(strings.Repeat("a", 64<<10))), errBody},
		{io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(errRead)), errRead},
		{iotest.ErrReader(io.ErrUnexpectedEOF), errBody},
	}
	for i, tc := range tests {
		var out bytes.Buffer
		w := bufio.NewWriter(&out)
		err := copyBody(t.Context(), newDataWriter(w, 1<<20), tc.r)
		if !errors.Is(err, tc.want) || (tc.want != nil && !errors.Is(err, errBody)) {
			t.Errorf("%d: err = %v, want %v", i, err, tc.want)
		}
	}
}

func FuzzDataWriter(f *testing.F) {
	for _, s := range []string{"", "a\r\n.b\n\rc\r", "..\r\n.\r\n", "\x00\xff"} {
		f.Add(s, uint8(3), int64(1<<20))
	}
	f.Fuzz(func(t *testing.T, in string, chunk uint8, limit int64) {
		want := reference(in)
		got, d := stuff(t, in, int(chunk)+1, 1<<30)
		if got != want {
			t.Fatalf("%q: got %q, want %q", in, got, want)
		}
		checkLines(t, in, got)
		if int64(len(unstuff(got))) != d.sent {
			t.Fatalf("%q: counted %d, payload %d", in, d.sent, len(unstuff(got)))
		}
		if limit < 0 {
			limit = -limit
		}
		limit %= d.sent + 2
		cut, dl := stuff(t, in, int(chunk)+1, limit)
		if int64(len(unstuff(cut))) > limit || dl.sent != d.sent || dl.over != (d.sent > limit) {
			t.Fatalf("%q limit %d: wrote %d, counted %d, over %v", in, limit, len(unstuff(cut)), dl.sent, dl.over)
		}
	})
}

// checkLines checks a DATA payload: no bare CR or LF, every line ends in CRLF, and every line starting with
// '.' is stuffed.
func checkLines(t *testing.T, in, payload string) {
	t.Helper()
	for l := range strings.SplitAfterSeq(payload, "\r\n") {
		content := strings.TrimSuffix(l, "\r\n")
		if strings.ContainsAny(content, "\r\n") || (l != "" && !strings.HasSuffix(l, "\r\n")) {
			t.Fatalf("%q: bad line %q", in, l)
		}
		if strings.HasPrefix(content, ".") && !strings.HasPrefix(content, "..") {
			t.Fatalf("%q: unstuffed line %q", in, l)
		}
	}
}
