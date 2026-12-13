// SPDX-License-Identifier: MIT

package lmtp

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadReply(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in      string
		wantEnh bool
		want    reply
		err     error
	}{
		{"250 OK\r\n", false, reply{code: 250}, nil},
		{"250\r\n", false, reply{code: 250}, nil},
		{"250 2.1.5 OK\r\n", true, reply{code: 250, enh: Enhanced{2, 1, 5}}, nil},
		{"250 2.1.5 OK\r\n", false, reply{code: 250}, nil},
		{"550 5.1.1\n", true, reply{code: 550, enh: Enhanced{5, 1, 1}}, nil},
		{"452-4.2.2 first\r\n452 4.2.9 second\r\n", true, reply{code: 452, enh: Enhanced{4, 2, 2}}, nil},
		{"250-a\r\n251 b\r\n", false, reply{}, errCodeMismatch},
		{"25\r\n", false, reply{}, errMalformed},
		{"150 x\r\n", false, reply{}, errMalformed},
		{"650 x\r\n", false, reply{}, errMalformed},
		{"2a0 x\r\n", false, reply{}, errMalformed},
		{"25a x\r\n", false, reply{}, errMalformed},
		{"250x\r\n", false, reply{}, errMalformed},
		{"", false, reply{}, io.ErrUnexpectedEOF},
		{"250 no newline", false, reply{}, io.ErrUnexpectedEOF},
		{"250-a\r\n", false, reply{}, io.ErrUnexpectedEOF},
		{"250 " + strings.Repeat("x", maxReplyLine-6) + "\r\n", false, reply{code: 250}, nil},
		{"250 " + strings.Repeat("x", maxReplyLine-5) + "\r\n", false, reply{}, errLineTooLong},
		{"250 " + strings.Repeat("x", 5000) + "\r\n", false, reply{}, errLineTooLong},
		{strings.Repeat("250-x\r\n", maxReplyLines-1) + "250 x\r\n", false, reply{code: 250}, nil},
		{strings.Repeat("250-x\r\n", maxReplyLines) + "250 x\r\n", false, reply{}, errTooManyLines},
	}
	for _, tc := range tests {
		got, err := readReply(bufio.NewReaderSize(strings.NewReader(tc.in), 4096), tc.wantEnh, nil)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("readReply(%.40q) = %+v, %v; want %+v, %v", tc.in, got, err, tc.want, tc.err)
		}
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestReadReplyNetworkError(t *testing.T) {
	t.Parallel()
	errNet := errors.New("reset")
	if _, err := readReply(bufio.NewReader(errReader{errNet}), false, nil); !errors.Is(err, errNet) {
		t.Errorf("err = %v", err)
	}
}

func TestParseEnhanced(t *testing.T) {
	t.Parallel()
	tests := map[string]Enhanced{
		"2.0.0":             {2, 0, 0},
		"2.0.0 Saved":       {2, 0, 0},
		"2.999.999 x":       {2, 999, 999},
		"2.1000.0":          {},
		"2.0":               {},
		"2.0.0.0":           {},
		"2..0":              {},
		"22.0.0":            {},
		"4.0.0":             {}, // class differs from the basic code
		"2.a.0":             {},
		"":                  {},
		"Saved 2.0.0":       {},
		"<a@example.com> x": {},
	}
	for in, want := range tests {
		if got := parseEnhanced(in, 250); got != want {
			t.Errorf("parseEnhanced(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestCaps(t *testing.T) {
	t.Parallel()
	in := "250-lmtp.example.net\r\n250-8bitmime\r\n250-SIZE 1024\r\n250-SMTPUTF8\r\n" +
		"250-ENHANCEDSTATUSCODES\r\n250-STARTTLS\r\n250-PIPELINING\r\n250 X-UNKNOWN y\r\n"
	var c caps
	if _, err := readReply(bufio.NewReader(strings.NewReader(in)), false, &c); err != nil {
		t.Fatal(err)
	}
	want := caps{size: true, sizeLimit: 1024, eightBitMIME: true, smtpUTF8: true, enhanced: true, startTLS: true}
	if c != want {
		t.Errorf("caps = %+v, want %+v", c, want)
	}
	// The first line is the server's domain, never a capability.
	c = caps{}
	if _, err := readReply(bufio.NewReader(strings.NewReader("250-SIZE 10\r\n250 8BITMIME\r\n")), false, &c); err != nil {
		t.Fatal(err)
	}
	if c != (caps{eightBitMIME: true}) {
		t.Errorf("caps = %+v", c)
	}
	for param, limit := range map[string]int64{"": 0, " 0": 0, " -5": 0, " x": 0, " 99999999999": 99999999999} {
		c = caps{}
		c.add("SIZE" + param)
		if !c.size || c.sizeLimit != limit {
			t.Errorf("SIZE%q: %+v", param, c)
		}
	}
}

func FuzzReadReply(f *testing.F) {
	for _, s := range []string{"250 2.0.0 OK\r\n", "250-a\r\n250 b\r\n", "550 5.1.1 <x@example.com>\r\n", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		var c caps
		rp, err := readReply(bufio.NewReaderSize(strings.NewReader(in), 4096), true, &c)
		if err != nil {
			return
		}
		if rp.code < 200 || rp.code > 599 {
			t.Fatalf("code %d", rp.code)
		}
		if !rp.enh.IsZero() && int(rp.enh.Class) != rp.code/100 {
			t.Fatalf("enhanced %v for code %d", rp.enh, rp.code)
		}
	})
}
