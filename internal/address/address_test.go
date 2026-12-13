// SPDX-License-Identifier: MIT

package address

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) Address {
	t.Helper()
	a, err := Parse(s)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return a
}

// atLimit is exactly 254 octets, the longest allowed address.
var atLimit = "a@" + strings.Repeat("b", 60) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + "." +
	strings.Repeat("e", 63)

func TestParseValid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		utf8 bool
	}{
		{name: "simple", in: "alice@example.com"},
		{name: "letter and digit edges", in: "AZaz09@AZaz09.example"},
		{name: "atext specials", in: "a!#$%&'*+-/=?^_`{|}~z@example.com"},
		{name: "dotted local", in: "first.last@example.com"},
		{name: "subaddress", in: "alice+news@example.com"},
		{name: "mixed case", in: "Alice@Example.COM"},
		{name: "quoted space", in: `"alice smith"@example.com`},
		{name: "quoted specials", in: `"a,b;c:d[e]f(g)h"@example.com`},
		{name: "quoted at", in: `"a@b"@example.com`},
		{name: "quoted pair", in: `"a\"b\\c"@example.com`},
		{name: "quoted pair space", in: `"a\ b"@example.com`},
		{name: "quoted pair tilde", in: `"a\~b"@example.com`},
		{name: "quoted empty", in: `""@example.com`},
		{name: "quoted utf8", in: "\"a\u00a1b\"@example.com", utf8: true},
		{name: "hyphenated domain", in: "alice@mail-1.example.com"},
		{name: "single label domain", in: "alice@localhost"},
		{name: "utf8 local", in: "jos\u00e9@example.com", utf8: true},
		{name: "utf8 domain", in: "alice@b\u00fccher.example", utf8: true},
		{name: "first non-control after C1", in: "a\u00a1@example.com", utf8: true},
		{name: "local at limit", in: strings.Repeat("a", 64) + "@example.com"},
		{name: "label at limit", in: "a@" + strings.Repeat("b", 63) + ".example"},
		// The 63-octet limit is on the A-label, which isn't computed yet (design §14).
		{name: "long utf8 label", in: "a@" + strings.Repeat("\u4e2d", 22) + ".example", utf8: true},
		{name: "address at limit", in: atLimit},
		// Assigned neighbours of the rejected private-use and noncharacter ranges.
		{name: "before private use", in: "a\ud7fb@example.com", utf8: true},
		{name: "after private use", in: "a\uf900@example.com", utf8: true},
		{name: "before noncharacters", in: "a\ufdcf@example.com", utf8: true},
		{name: "after noncharacters", in: "a\ufdf0@example.com", utf8: true},
		{name: "replacement character", in: "a\ufffd@example.com", utf8: true},
		{name: "supplementary letter", in: "a\U00020000@example.com", utf8: true},
		// One accepted non-ASCII code point from each allowed category: L, M, N, P and S.
		{name: "combining mark", in: "jose\u0301@example.com", utf8: true},
		{name: "non-ASCII digit", in: "a\u0661@example.com", utf8: true},
		{name: "non-ASCII symbol", in: "a\u20ac@example.com", utf8: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := mustParse(t, tt.in)
			if a.Wire() != tt.in {
				t.Error("Wire() differs from the input")
			}
			if a.IsNull() || !a.IsValid() {
				t.Errorf("IsNull() = %t, IsValid() = %t", a.IsNull(), a.IsValid())
			}
			if got := a.NeedsSMTPUTF8(); got != tt.utf8 {
				t.Errorf("NeedsSMTPUTF8() = %t, want %t", got, tt.utf8)
			}
		})
	}
}

// Edge case 33 (design §9): CR, LF, '<' and '>' never reach LMTP. Characters inside quotes reach only the
// forbidden-character check, so those rows pin its boundaries.
func TestParseInvalid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want error
	}{
		{name: "empty", in: "", want: ErrEmpty},
		{name: "one over limit", in: atLimit + "e", want: ErrTooLong},
		{name: "too long", in: "a@" + strings.Repeat("b.", 126) + "cd", want: ErrTooLong},
		{name: "invalid utf8", in: "a\xff@example.com", want: ErrInvalidUTF8},
		{name: "CR", in: "a\r@example.com", want: ErrForbidden},
		{name: "LF", in: "a@example.com\n", want: ErrForbidden},
		{name: "CRLF injection", in: "a@example.com\r\nRCPT TO:<b@example.net>", want: ErrForbidden},
		{name: "NUL", in: "a\x00@example.com", want: ErrForbidden},
		{name: "quoted tab", in: "\"a\tb\"@example.com", want: ErrForbidden},
		{name: "quoted unit separator", in: "\"a\x1fb\"@example.com", want: ErrForbidden},
		{name: "quoted DEL", in: "\"a\x7fb\"@example.com", want: ErrForbidden},
		{name: "quoted first C1", in: "\"a\u0080b\"@example.com", want: ErrForbidden},
		{name: "quoted last C1", in: "\"a\u009fb\"@example.com", want: ErrForbidden},
		{name: "quoted NBSP", in: "\"a\u00a0b\"@example.com", want: ErrForbidden},
		{name: "ideographic space", in: "alice\u3000smith@example.com", want: ErrForbidden},
		{name: "line separator", in: "a\u2028b@example.com", want: ErrForbidden},
		{name: "paragraph separator", in: "a\u2029b@example.com", want: ErrForbidden},
		{name: "bidi override", in: "x\u202egro@example.com", want: ErrForbidden},
		{name: "bidi isolate", in: "x\u2066y@example.com", want: ErrForbidden},
		{name: "zero width space", in: "a\u200bb@example.com", want: ErrForbidden},
		{name: "BOM", in: "\ufeffa@example.com", want: ErrForbidden},
		{name: "less than", in: "<a@example.com", want: ErrForbidden},
		{name: "greater than", in: "a@example.com>", want: ErrForbidden},
		{name: "null path", in: "<>", want: ErrForbidden},
		{name: "quoted angle", in: `"<a>"@example.com`, want: ErrForbidden},
		{name: "private use", in: "a\ue000@example.com", want: ErrCodePoint},
		{name: "last BMP private use", in: "a\uf8ff@example.com", want: ErrCodePoint},
		{name: "plane 15 private use", in: "a\U000f0000@example.com", want: ErrCodePoint},
		{name: "plane 16 private use", in: "a\U0010fffd@example.com", want: ErrCodePoint},
		{name: "quoted private use", in: "\"a\ue000b\"@example.com", want: ErrCodePoint},
		{name: "private use domain", in: "a@b\ue000.example", want: ErrCodePoint},
		{name: "unassigned", in: "a\u0378@example.com", want: ErrCodePoint},
		{name: "unassigned plane 3", in: "a@b\U0003fffd.example", want: ErrCodePoint},
		{name: "first noncharacter", in: "a\ufdd0@example.com", want: ErrCodePoint},
		{name: "last arabic noncharacter", in: "a\ufdef@example.com", want: ErrCodePoint},
		{name: "U+FFFE", in: "a\ufffe@example.com", want: ErrCodePoint},
		{name: "U+FFFF", in: "a\uffff@example.com", want: ErrCodePoint},
		{name: "plane 2 noncharacter", in: "a\U0002fffe@example.com", want: ErrCodePoint},
		{name: "last code point", in: "a\U0010ffff@example.com", want: ErrCodePoint},
		{name: "forbidden before code point", in: "a\ue000\u200b@example.com", want: ErrForbidden},
		{name: "code point before grammar", in: "a..\ue000@example.com", want: ErrCodePoint},
		{name: "no at", in: "alice", want: ErrNoAt},
		{name: "unquoted space", in: "alice smith@example.com", want: ErrLocalPart},
		{name: "leading space", in: " alice@example.com", want: ErrLocalPart},
		{name: "two ats", in: "a@b@example.com", want: ErrLocalPart},
		{name: "empty local", in: "@example.com", want: ErrLocalPart},
		{name: "local too long", in: strings.Repeat("a", 65) + "@example.com", want: ErrLocalPart},
		{name: "leading dot", in: ".a@example.com", want: ErrLocalPart},
		{name: "trailing dot", in: "a.@example.com", want: ErrLocalPart},
		{name: "double dot", in: "a..b@example.com", want: ErrLocalPart},
		{name: "unterminated quote", in: `"a@example.com`, want: ErrLocalPart},
		{name: "lone quote", in: `"@example.com`, want: ErrLocalPart},
		{name: "text after quote", in: `"a"b@example.com`, want: ErrLocalPart},
		{name: "inner quote", in: `"a"."b"@example.com`, want: ErrLocalPart},
		{name: "trailing backslash", in: `"a\"@example.com`, want: ErrLocalPart},
		{name: "escaped non-ascii", in: "\"a\\\u00e9\"@example.com", want: ErrLocalPart},
		{name: "empty domain", in: "a@", want: ErrDomain},
		{name: "empty label", in: "a@example..com", want: ErrDomain},
		{name: "trailing dot domain", in: "a@example.com.", want: ErrDomain},
		{name: "leading hyphen", in: "a@-example.com", want: ErrDomain},
		{name: "trailing hyphen", in: "a@example-.com", want: ErrDomain},
		{name: "underscore", in: "a@ex_ample.com", want: ErrDomain},
		{name: "domain special", in: "a@ex!ample.com", want: ErrDomain},
		{name: "domain space", in: "a@ex ample.com", want: ErrDomain},
		{name: "address literal", in: "a@[192.0.2.1]", want: ErrDomain},
		{name: "label too long", in: "a@" + strings.Repeat("b", 64) + ".com", want: ErrDomain},
		{name: "ideographic dot", in: "a@example\u3002com", want: ErrDomain},
		{name: "fullwidth dot", in: "a@example\uff0ecom", want: ErrDomain},
		{name: "halfwidth dot", in: "a@example\uff61com", want: ErrDomain},
	}
	// Specials that are valid only inside quotes.
	for _, c := range `,;:[]\"()` {
		tests = append(tests, struct {
			name string
			in   string
			want error
		}{name: "unquoted " + string(c), in: "a" + string(c) + "b@example.com", want: ErrLocalPart})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, err := Parse(tt.in)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Parse() error = %v, want %v", err, tt.want)
			}
			if a.IsValid() {
				t.Error("a failed Parse returned a valid Address")
			}
			if tt.in != "" && strings.Contains(err.Error(), tt.in) {
				t.Error("the error contains the input")
			}
		})
	}
}

// Every C0 control, DEL and C1 control is rejected, even inside quotes.
func TestParseControls(t *testing.T) {
	t.Parallel()
	var controls []rune
	for r := range rune(0x20) {
		controls = append(controls, r)
	}
	controls = append(controls, 0x7f)
	for r := rune(0x80); r < 0xa0; r++ {
		controls = append(controls, r)
	}
	for _, r := range controls {
		for _, s := range []string{"a" + string(r) + "@example.com", `"` + string(r) + `"@example.com`} {
			if _, err := Parse(s); !errors.Is(err, ErrForbidden) {
				t.Errorf("Parse(U+%04X) error = %v, want ErrForbidden", r, err)
			}
			if _, err := ParseReversePath(s); !errors.Is(err, ErrForbidden) {
				t.Errorf("ParseReversePath(U+%04X) error = %v, want ErrForbidden", r, err)
			}
		}
	}
}

// Edge case 12 (design §2.2): an empty sender or exactly "<>" is the null sender. Other senders get only the
// §5.3 checks.
func TestParseReversePath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		null bool
		want error
	}{
		{name: "empty is null", in: "", null: true},
		{name: "angle brackets are null", in: "<>", null: true},
		{name: "simple", in: "alice@example.com"},
		{name: "address literal", in: "user@[192.0.2.1]"},
		{name: "double dot", in: "taro..yamada@example.net"},
		{name: "trailing dot", in: "user.@example.net"},
		{name: "underscore domain", in: "bounce@mail_out.example.net"},
		{name: "quoted space", in: `"a b"@example.com`},
		{name: "utf8", in: "jos\u00e9@b\u00fccher.example"},
		{name: "at limit", in: atLimit},
		{name: "too long", in: atLimit + "e", want: ErrTooLong},
		// Recipients reject these (ErrCodePoint); a sender never selects a mailbox.
		{name: "private use", in: "a\ue000@example.com"},
		{name: "noncharacter", in: "a\uffff@example.com"},
		{name: "unassigned", in: "a@b\u0378.example"},
		{name: "bracketed", in: "<alice@example.com>", want: ErrForbidden},
		{name: "single angle", in: "<", want: ErrForbidden},
		{name: "CRLF", in: "a@example.com\r\nRSET", want: ErrForbidden},
		{name: "bidi override", in: "x\u202egro@example.com", want: ErrForbidden},
		{name: "invalid utf8", in: "a\xff@example.com", want: ErrInvalidUTF8},
		{name: "no at", in: "MAILER-DAEMON", want: ErrNoAt},
		{name: "empty local", in: "@example.com", want: ErrLocalPart},
		{name: "unquoted space", in: "a b@example.com", want: ErrLocalPart},
		{name: "bad quote", in: `"a"b"@example.com`, want: ErrLocalPart},
		{name: "unterminated quote", in: `"a b@example.com`, want: ErrLocalPart},
		{name: "empty domain", in: "a@", want: ErrDomain},
		{name: "domain space", in: "a@example .com", want: ErrDomain},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, err := ParseReversePath(tt.in)
			if !errors.Is(err, tt.want) {
				t.Fatalf("ParseReversePath() error = %v, want %v", err, tt.want)
			}
			switch {
			case tt.want != nil:
				if a.IsValid() {
					t.Error("a failed parse returned a valid Address")
				}
			case a.IsNull() != tt.null:
				t.Errorf("IsNull() = %t, want %t", a.IsNull(), tt.null)
			case !tt.null && a.Wire() != tt.in:
				t.Error("Wire() differs from the input")
			}
		})
	}
}

func TestNull(t *testing.T) {
	t.Parallel()
	a := Null()
	if !a.IsValid() || !a.IsNull() || a.Wire() != "" || a.NeedsSMTPUTF8() {
		t.Errorf("Null: IsValid %t, IsNull %t, Wire %q, NeedsSMTPUTF8 %t", a.IsValid(), a.IsNull(), a.Wire(),
			a.NeedsSMTPUTF8())
	}
	if _, err := a.WithDetail(detailOf(t, "x+y@example.com")); !errors.Is(err, ErrEmpty) {
		t.Errorf("WithDetail on null: %v", err)
	}
	if same, err := a.WithDetail(Detail{}); err != nil || !same.IsNull() {
		t.Errorf("WithDetail(zero) on null: %v", err)
	}
}

// A quoted sender keeps its quoted-local-part rules: no detail is cut, and none can be added.
func TestReversePathQuoted(t *testing.T) {
	t.Parallel()
	a := mustReversePath(t, `"a+b"@example.com`)
	if _, d := a.Key(defaultOpts); !d.IsZero() {
		t.Error("detail cut from a quoted sender")
	}
	if _, err := a.WithDetail(detailOf(t, "x+y@example.com")); !errors.Is(err, ErrDetailTarget) {
		t.Errorf("WithDetail: %v", err)
	}
}

// The zero Address is invalid, never the null sender: using it panics instead of sending MAIL FROM:<>.
func TestZeroAddress(t *testing.T) {
	t.Parallel()
	var zero Address
	if zero.IsValid() || zero.IsNull() {
		t.Fatal("the zero Address is valid or null")
	}
	valid := mustParse(t, "a@example.com")
	uses := map[string]func(){
		"Wire":          func() { _ = zero.Wire() },
		"NeedsSMTPUTF8": func() { _ = zero.NeedsSMTPUTF8() },
		"Key":           func() { _, _ = zero.Key(defaultOpts) },
		"DomainKey":     func() { _ = zero.DomainKey() },
		"WithDetail":    func() { _, _ = zero.WithDetail(Detail{}) },
		"SameWire":      func() { _ = valid.SameWire(zero) },
	}
	for name, use := range uses {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if r := recover(); r != "address: use of the zero Address" {
					t.Errorf("panic = %v", r)
				}
			}()
			use()
		})
	}
}

func TestSameWire(t *testing.T) {
	t.Parallel()
	a := mustParse(t, "alice@example.com")
	tests := []struct {
		name string
		b    Address
		want bool
	}{
		{name: "same value", b: mustParse(t, "alice@example.com"), want: true},
		{name: "itself", b: a, want: true},
		{name: "case differs", b: mustParse(t, "Alice@example.com")},
		{name: "other", b: mustParse(t, "bob@example.com")},
		{name: "null", b: Null()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if a.SameWire(tt.b) != tt.want || tt.b.SameWire(a) != tt.want {
				t.Errorf("SameWire() = %t, want %t", a.SameWire(tt.b), tt.want)
			}
		})
	}
	if !Null().SameWire(Null()) {
		t.Error("null isn't the same as null")
	}
}

func TestDigest(t *testing.T) {
	t.Parallel()
	ref := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])[:8]
	}
	a := "alice@example.com"
	b := "Bob+x@example.net"
	tests := []struct {
		name  string
		addrs []string
		want  string
	}{
		{name: "none", addrs: nil, want: "e3b0c442"}, // SHA-256 of the empty string
		{name: "one", addrs: []string{a}, want: ref("alice@example.com")},
		{name: "two", addrs: []string{a, b}, want: ref("alice@example.com\x00Bob+x@example.net")},
		{name: "order matters", addrs: []string{b, a}, want: ref("Bob+x@example.net\x00alice@example.com")},
		{name: "duplicates count", addrs: []string{a, a}, want: ref("alice@example.com\x00alice@example.com")},
		{name: "grammar failure kept raw", addrs: []string{a, "Bob..x@example.net"}, want: ref("alice@example.com\x00Bob..x@example.net")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Digest(tt.addrs); got != tt.want {
				t.Errorf("Digest() = %s, want %s", got, tt.want)
			}
		})
	}
}

// Each character class of design §5.3 is flagged with its own error, also when the string is over-long, so the
// length can never hide it (Parse checks the length first).
func TestCheckForgedClasses(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 300)
	tests := []struct {
		s    string
		want error
	}{
		{"", ErrEmpty},
		{"a\xff@example.com", ErrInvalidUTF8},
		{"a\xed\xa0\x80@example.com", ErrInvalidUTF8}, // an encoded surrogate
		{"a\xff\r@example.com", ErrInvalidUTF8},       // UTF-8 is checked before characters
	}
	for _, r := range []rune{
		0x00, '\t', '\n', '\r', 0x1f, 0x7f, '<', '>', 0x80, 0x85, 0x9f, 0xa0, 0x1680, 0x2003, 0x202f, 0x3000, 0x2028,
		0x2029, 0x200b, 0x200e, 0x202e, 0x2066, 0xfeff, 0xad,
	} {
		tests = append(tests, struct {
			s    string
			want error
		}{"a" + string(r) + "b@example.com", ErrForbidden})
	}
	for _, tt := range tests {
		for _, s := range []string{tt.s, long + tt.s} {
			if s == long {
				continue // the over-long form of "" isn't empty
			}
			if err := CheckForged(s); !exactly(err, tt.want) {
				t.Errorf("CheckForged(%q) = %v, want %v", s, err, tt.want)
			}
			if _, err := Parse(s); err == nil {
				t.Errorf("Parse(%q) accepted a flagged string", s)
			}
		}
	}
	if err := CheckForged(long + "\xff"); !exactly(err, ErrInvalidUTF8) {
		t.Errorf("over-long invalid UTF-8: %v", err)
	}
}

// CheckForged flags what no SMTP session can produce, whatever the length; grammar failures aren't flagged.
func TestCheckForged(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", maxAddress)
	if !errors.Is(CheckForged(""), ErrEmpty) || !errors.Is(CheckForged("a\xff@example.com"), ErrInvalidUTF8) ||
		!errors.Is(CheckForged(long+"\r\n@example.com"), ErrForbidden) {
		t.Error("wrong error")
	}
	for _, s := range []string{
		"", "a\rb@example.com", "a\nb@example.com", "a\x00b@example.com", "<a@example.com>", "a\x7f@example.com",
		"a\u0085@example.com", "a\u202e@example.com", "a\u200b@example.com", "a\u00a0b@example.com",
		"a\u2028@example.com", "a\xff@example.com", long + "\r\n@example.com",
	} {
		if CheckForged(s) == nil {
			t.Errorf("%q not flagged", s)
		}
	}
	for _, s := range []string{
		"alice@example.com", "a..b@example.com", "postmaster", "a b@example.com", "user@[192.0.2.1]",
		long + "@example.com", "\u00e9l\u00e8ve@example.com",
	} {
		if CheckForged(s) != nil {
			t.Errorf("%q flagged", s)
		}
		if _, err := Parse(s); err == nil && s != "alice@example.com" && s != "\u00e9l\u00e8ve@example.com" {
			t.Errorf("%q parses; the case is meant to fail the grammar", s)
		}
	}
}

// exactly reports whether err is want itself, not a wrapper that could add input.
func exactly(err, want error) bool { return errors.Is(err, want) && errors.Unwrap(err) == nil }

// Digest refuses NUL inside an entry ("a\x00b" and "a","b" would collide) and an empty entry (nil and {""}).
func TestDigestRejects(t *testing.T) {
	t.Parallel()
	for _, raw := range [][]string{{"a\x00b@example.com"}, {""}, {"a@example.com", ""}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q: no panic", raw)
				}
			}()
			_ = Digest(raw)
		}()
	}
}
