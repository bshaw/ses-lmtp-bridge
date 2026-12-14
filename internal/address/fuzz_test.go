// SPDX-License-Identifier: MIT

package address

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

var fuzzSeeds = []string{
	"alice@example.com", "alice+x@example.com", "Alice+NeWs@Example.COM", `"a b"@example.com`,
	`"a\"b"@example.com`, `"a+b"@example.com`, "+a@example.com", "ab@c.example", "a.b+c-d@example.com",
	"a\r\n@example.com", "<a@example.com>", "a@[192.0.2.1]", "taro..yamada@example.net", "jos\u00e9@b\u00fccher.example",
	"\u212aate@example.com", "x\u202egro@example.com", "a@example\u3002com", "", "@", `"`, "<>",
	"a\ue000@example.com", "a\ufdd0@example.com", "a@b\U0010ffff.example", "a\u0378@example.com", "\"\ufffe\"@example.com",
}

func FuzzParse(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s, "+")
		f.Add(s, "+-.")
	}
	f.Fuzz(func(t *testing.T, s, delims string) {
		a, err := Parse(s)
		if (err == nil) != referenceAccepts(s) {
			t.Fatalf("Parse error = %v, but the reference parser disagrees", err)
		}
		if err != nil {
			if a.IsValid() {
				t.Fatal("error with a valid Address")
			}
			return
		}
		checkAccepted(t, a, s)
		if r, err := ParseReversePath(s); err != nil || r.Wire() != s {
			t.Fatalf("a valid recipient isn't a valid sender: %v", err)
		}
		opts := KeyOptions{Delimiters: delims}
		checkDetailRoundTrip(t, a, s, opts)
		checkKeyBoundary(t, s, opts)
	})
}

func FuzzParseReversePath(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := ParseReversePath(s)
		switch {
		case err != nil:
			if a.IsValid() {
				t.Fatal("error with a valid Address")
			}
		case s == "" || s == "<>":
			if !a.IsNull() || a.Wire() != "" {
				t.Fatal("null sender not recognised")
			}
		default:
			checkAccepted(t, a, s)
		}
	})
}

// checkAccepted asserts what every accepted address guarantees.
func checkAccepted(t *testing.T, a Address, s string) {
	t.Helper()
	if a.IsNull() || a.Wire() != s {
		t.Fatal("Wire() differs from the input")
	}
	if len(s) > maxAddress || !utf8.ValidString(s) {
		t.Fatal("accepted an over-long or invalid UTF-8 address")
	}
	if strings.ContainsFunc(s, referenceForbidden) {
		t.Fatal("accepted a forbidden character")
	}
	if at := strings.LastIndexByte(s, '@'); at < 1 || at == len(s)-1 {
		t.Fatal("accepted an address without a local part and domain")
	}
	if got := fmt.Sprintf("%v|%+v|%#v|%s|%q|%x", a, a, a, a, a, a); got != strings.Repeat(Redacted+"|", 5)+Redacted {
		t.Fatalf("formatting isn't redacted: %s", got)
	}
}

// checkDetailRoundTrip: a detail is a suffix of an unquoted local part, and re-attaching it to the stripped
// address gives back the input with the same key.
func checkDetailRoundTrip(t *testing.T, a Address, s string, opts KeyOptions) {
	t.Helper()
	k, d := a.Key(opts)
	if same, _ := a.WithDetail(Detail{}); !same.SameWire(a) {
		t.Fatal("WithDetail(zero) changed the address")
	}
	if d.IsZero() {
		return
	}
	if s[0] == '"' {
		t.Fatal("detail cut from a quoted local part")
	}
	at := strings.LastIndexByte(s, '@')
	base, ok := strings.CutSuffix(s[:at], d.s())
	if !ok || base == "" {
		t.Fatal("detail isn't a proper suffix of the local part")
	}
	// The stripped address alone may be invalid ("a.+x" with delimiter "+"): then it's only a key.
	stripped, err := Parse(base + s[at:])
	if err != nil {
		return
	}
	again, err := stripped.WithDetail(d)
	if err != nil || again.Wire() != s {
		t.Fatalf("detail round trip: %v", err)
	}
	if k2, _ := stripped.Key(opts); k2 != k {
		t.Fatal("the stripped address has a different key")
	}
}

// checkKeyBoundary: moving the last character of the local part into the domain gives a different key.
func checkKeyBoundary(t *testing.T, s string, opts KeyOptions) {
	t.Helper()
	at := strings.LastIndexByte(s, '@')
	_, size := utf8.DecodeLastRuneInString(s[:at])
	moved, err := Parse(s[:at-size] + "@" + s[at-size:at] + s[at+1:])
	if err != nil {
		return
	}
	if k, _ := moved.Key(opts); k == key(t, s, opts) {
		t.Fatal("moving a character across the @ kept the key")
	}
}

// The reference recipient grammar: RFC 5321 Mailbox with RFC 6531 UTF8-non-ascii, written independently of
// the parser as regular expressions plus length and character rules.
var (
	refAtext  = "[A-Za-z0-9!#$%&'*+\\-/=?^_`{|}~\\x{80}-\\x{10FFFF}]"
	refLocal  = regexp.MustCompile(`^(?:` + refAtext + `+(?:\.` + refAtext + `+)*|"(?:[\x20\x21\x23-\x5b\x5d-\x7e\x{80}-\x{10FFFF}]|\\[\x20-\x7e])*")$`)
	refLabel  = regexp.MustCompile(`^[A-Za-z0-9\x{80}-\x{10FFFF}](?:[A-Za-z0-9\x{80}-\x{10FFFF}-]*[A-Za-z0-9\x{80}-\x{10FFFF}])?$`)
	refIDNDot = regexp.MustCompile("[\u3002\uff0e\uff61]")
)

func referenceForbidden(r rune) bool {
	return unicode.IsControl(r) || r == '<' || r == '>' ||
		r >= 0x80 && (unicode.IsSpace(r) || unicode.Is(unicode.Cf, r))
}

// referenceUnlisted: a non-ASCII private-use code point or noncharacter, by their ranges, or one in no Unicode
// category table but C and Cn (unassigned).
func referenceUnlisted(r rune) bool {
	switch {
	case r <= unicode.MaxASCII:
		return false
	case 0xe000 <= r && r <= 0xf8ff, r >= 0xf0000 && r&0xffff <= 0xfffd:
		return true
	case 0xfdd0 <= r && r <= 0xfdef, r&0xfffe == 0xfffe:
		return true
	}
	for name, table := range unicode.Categories {
		if name != "C" && name != "Cn" && unicode.Is(table, r) {
			return false
		}
	}
	return true
}

// The implementation and the reference agree on every code point that passes the forbidden-character check,
// so CI checks the whole range without fuzzing.
func TestUnlistedMatchesReference(t *testing.T) {
	t.Parallel()
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) || forbidden(r) {
			continue
		}
		if unlisted(r) != referenceUnlisted(r) {
			t.Errorf("U+%04X: unlisted = %t, reference = %t", r, unlisted(r), referenceUnlisted(r))
		}
	}
}

func referenceAccepts(s string) bool {
	if s == "" || len(s) > 254 || !utf8.ValidString(s) || strings.ContainsFunc(s, referenceForbidden) ||
		strings.ContainsFunc(s, referenceUnlisted) {
		return false
	}
	local, domain, ok := strings.CutLast(s, "@")
	if !ok {
		return false
	}
	if len(local) > 64 || !refLocal.MatchString(local) || refIDNDot.MatchString(domain) {
		return false
	}
	for label := range strings.SplitSeq(domain, ".") {
		ascii := !strings.ContainsFunc(label, func(r rune) bool { return r > unicode.MaxASCII })
		if !refLabel.MatchString(label) || ascii && len(label) > 63 {
			return false
		}
	}
	return true
}

// FuzzCheckForged checks CheckForged against the reference character rules, whatever the length, and the
// split design §2.2 relies on: a flagged string never parses, and an unflagged one that fails Parse fails only
// the grammar, the length limits or the code-point check.
func FuzzCheckForged(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
		f.Add(strings.Repeat("a", maxAddress) + s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		err := CheckForged(s)
		var want error
		switch {
		case s == "":
			want = ErrEmpty
		case !utf8.ValidString(s):
			want = ErrInvalidUTF8
		case strings.ContainsFunc(s, referenceForbidden):
			want = ErrForbidden
		}
		if !exactly(err, want) {
			t.Fatalf("CheckForged = %v, want %v", err, want)
		}
		_, perr := Parse(s)
		switch {
		case err != nil && perr == nil:
			t.Fatal("a flagged string parses")
		case err == nil && perr != nil && !slices.ContainsFunc(
			[]error{ErrNoAt, ErrLocalPart, ErrDomain, ErrTooLong, ErrCodePoint},
			func(want error) bool { return exactly(perr, want) }):
			t.Fatalf("unflagged string fails Parse with %v", perr)
		}
	})
}

// FuzzParseDomainKey checks ParseDomainKey against Parse: a domain is accepted exactly when an address with
// the shortest local part and that domain is, and then its key is that address's DomainKey.
func FuzzParseDomainKey(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
		if _, domain, ok := strings.CutLast(s, "@"); ok {
			f.Add(domain)
		}
	}
	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseDomainKey(s)
		a, perr := Parse("a@" + s)
		if (err == nil) != (perr == nil) {
			t.Fatalf("ParseDomainKey error = %v, Parse error = %v", err, perr)
		}
		if err == nil && k != a.DomainKey() {
			t.Fatal("key differs from DomainKey")
		}
	})
}
