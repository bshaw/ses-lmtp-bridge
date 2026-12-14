// SPDX-License-Identifier: MIT

package address

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"strings"
)

// KeyOptions controls how an address is normalised for a mailbox lookup (design §3.3).
type KeyOptions struct {
	// CaseSensitiveLocal compares local parts exactly. By default they're compared case-insensitively.
	CaseSensitiveLocal bool
	// Delimiters is the set of subaddress delimiter characters; the local part is cut at the first one.
	// Empty disables subaddressing.
	Delimiters string
}

// Key is the comparable lookup form of an address: detail stripped, domain lowercase, local part lowercase
// unless [KeyOptions.CaseSensitiveLocal]. It's an HMAC under a random per-process key, so a reflective print
// of an enclosing struct shows only bytes that can't be reversed, and it redacts itself like [Address]. Those
// bytes are stable for the process lifetime, so code must still never log a Key.
//
// Only ASCII letters are folded. Unicode lowercasing maps some non-ASCII letters onto ASCII ones (KELVIN SIGN
// to k), which would let a different address match a mailbox; non-ASCII characters compare exactly, with
// no normalisation, until IDNA and internationalised matching are decided (design §14). So a U-label
// domain matches only the identical U-label.
//
// [KeyOptions] has no defaults: the caller (config) supplies the design's default delimiter "+".
type Key struct{ h [sha256.Size]byte }

// Detail is a subaddress detail, delimiter included, cut from an address by [Address.Key]. Like [Address],
// its value sits behind a func and it redacts itself.
type Detail struct{ s func() string }

var processKey = func() []byte {
	k := make([]byte, sha256.Size)
	_, _ = rand.Read(k) // crypto/rand.Read never returns an error; it crashes the program instead.
	return k
}()

// Prefixes keep address and domain keys apart; neither part can contain NUL.
func mac(parts ...string) Key {
	m := hmac.New(sha256.New, processKey)
	for _, p := range parts {
		_, _ = m.Write([]byte(p))
		_, _ = m.Write([]byte{0})
	}
	var k Key
	m.Sum(k.h[:0])
	return k
}

// Key returns the lookup key for a and the detail it cut off. A quoted local part has no detail, and neither
// has a local part that starts with a delimiter. The null reverse-path returns zero values.
func (a Address) Key(o KeyOptions) (Key, Detail) {
	v := a.get()
	if v.null {
		return Key{}, Detail{}
	}
	local, domain := v.raw[:v.at], v.raw[v.at+1:]
	var d Detail
	if !v.quoted && o.Delimiters != "" {
		if i := strings.IndexAny(local, o.Delimiters); i > 0 {
			detail := local[i:]
			local, d = local[:i], Detail{func() string { return detail }}
		}
	}
	if !o.CaseSensitiveLocal {
		local = foldASCII(local)
	}
	return mac("a", local, foldASCII(domain)), d
}

// DomainKey returns the lookup key for a's domain alone, for per-domain catch-alls. It never equals an
// address key.
func (a Address) DomainKey() Key {
	v := a.get()
	if v.null {
		return Key{}
	}
	return mac("d", foldASCII(v.raw[v.at+1:]))
}

// ParseDomainKey validates s as a recipient domain, with the checks [Parse] applies to the part after the
// '@', and returns its lookup key, equal to [Address.DomainKey] of every address in that domain. It's for the
// per-domain catch-alls in the mailbox map. Like Parse, its errors never include the input.
func ParseDomainKey(s string) (Key, error) {
	if err := checkCommon(s); err != nil {
		return Key{}, err
	}
	if strings.ContainsFunc(s, unlisted) {
		return Key{}, ErrCodePoint
	}
	if len(s) > maxAddress-2 { // room for the shortest local part and the '@'
		return Key{}, ErrTooLong
	}
	if err := checkDomain(s); err != nil {
		return Key{}, err
	}
	return mac("d", foldASCII(s)), nil
}

// AcceptsDetail reports whether [Address.WithDetail] can add a detail to a: false for a quoted local part and
// for the null reverse-path.
func (a Address) AcceptsDetail() bool {
	v := a.get()
	return !v.null && !v.quoted
}

// WithDetail returns a with d appended to its local part, re-validated as a recipient. An empty d returns
// a unchanged. A result over the RFC 5321 limits is [ErrDetailTooLong].
func (a Address) WithDetail(d Detail) (Address, error) {
	v := a.get()
	switch {
	case d.IsZero():
		return a, nil
	case v.null:
		return Address{}, ErrEmpty
	case v.quoted:
		return Address{}, ErrDetailTarget
	}
	detail := d.s()
	if v.at+len(detail) > maxLocal || len(v.raw)+len(detail) > maxAddress {
		return Address{}, ErrDetailTooLong
	}
	return Parse(v.raw[:v.at] + detail + v.raw[v.at:])
}

// foldASCII lowercases ASCII letters only.
func foldASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}

// IsZero reports whether d is empty.
func (d Detail) IsZero() bool { return d.s == nil }

// String returns [Redacted].
func (Key) String() string { return Redacted }

// GoString returns [Redacted].
func (Key) GoString() string { return Redacted }

// Format prints [Redacted] for every verb.
func (Key) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// LogValue returns [Redacted].
func (Key) LogValue() slog.Value { return slog.StringValue(Redacted) }

// MarshalText returns [Redacted].
func (Key) MarshalText() ([]byte, error) { return []byte(Redacted), nil }

// String returns [Redacted].
func (Detail) String() string { return Redacted }

// GoString returns [Redacted].
func (Detail) GoString() string { return Redacted }

// Format prints [Redacted] for every verb.
func (Detail) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// LogValue returns [Redacted].
func (Detail) LogValue() slog.Value { return slog.StringValue(Redacted) }

// MarshalText returns [Redacted].
func (Detail) MarshalText() ([]byte, error) { return []byte(Redacted), nil }
