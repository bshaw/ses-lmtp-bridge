// SPDX-License-Identifier: MIT

// Package address holds envelope addresses so that they can't leak (design §5.2).
//
// An [Address] keeps its value unexported. Every formatting path (String, GoString, Format, LogValue and
// MarshalText, which encoding/json and encoding/gob also use) returns a fixed redacted form. Only
// [Address.Wire] returns the raw value, for the LMTP client; mailbox lookups go through the opaque [Key] and
// [Address.SameWire], and the progress tag gets only [Digest].
package address

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Redacted is what every formatting method prints instead of an address.
const Redacted = "[address]"

// RFC 5321 §4.5.3.1 limits, in octets.
const (
	maxLocal = 64
	maxLabel = 63
	// A path is at most 256 octets including the angle brackets, which also keeps the domain under its
	// 255-octet limit.
	maxAddress = 254
)

// Parse errors. They never include the input.
var (
	ErrEmpty         = errors.New("address: empty")
	ErrTooLong       = errors.New("address: too long")
	ErrInvalidUTF8   = errors.New("address: invalid UTF-8")
	ErrForbidden     = errors.New("address: forbidden character")
	ErrCodePoint     = errors.New("address: private-use, unassigned or noncharacter code point")
	ErrNoAt          = errors.New("address: no @ separating local part and domain")
	ErrLocalPart     = errors.New("address: invalid local part")
	ErrDomain        = errors.New("address: invalid domain")
	ErrDetailTarget  = errors.New("address: detail cannot be added to a quoted local part")
	ErrDetailTooLong = errors.New("address: too long with the detail added")
)

// Address is a validated envelope address (RFC 5321 Mailbox, with RFC 6531 UTF-8), or the null reverse-path.
//
// The zero value is invalid, not the null reverse-path: an unset field or an ignored Parse error must never
// become MAIL FROM:<>. [Address.Wire] panics on it.
//
// The value sits behind a func: fmt prints unexported fields of an enclosing struct by reflection, without
// calling Format, and follows nested pointers on its bad-verb path, but prints a func only as its address.
// This also makes Address incomparable, so == can't be misused for matching; use [Address.Key] or
// [Address.SameWire].
type Address struct{ v func() *value }

type value struct {
	raw    string
	at     int  // index of the @ separating local part and domain
	quoted bool // the local part is a quoted string
	null   bool
}

var null = &value{null: true}

// Null returns the null reverse-path, sent as MAIL FROM:<>.
func Null() Address { return Address{func() *value { return null }} }

// Parse validates s as a recipient: an RFC 5321 Mailbox (RFC 6531 UTF-8 allowed), without angle brackets.
//
// Besides the grammar, it rejects every C0 and C1 control character, DEL, '<', '>', Unicode space, format
// (bidi, zero-width) and line or paragraph separator characters, address literals, and anything over the
// RFC 5321 length limits. It also rejects private-use, unassigned (in the toolchain's Unicode tables) and
// noncharacter code points with ErrCodePoint: they can't inject commands, but they can make one address look
// like another. The value is kept exactly as given: no case folding, no IDNA conversion, no trimming.
func Parse(s string) (Address, error) {
	if err := checkCommon(s); err != nil {
		return Address{}, err
	}
	if strings.ContainsFunc(s, unlisted) {
		return Address{}, ErrCodePoint
	}
	at := strings.LastIndexByte(s, '@')
	if at < 0 {
		return Address{}, ErrNoAt
	}
	quoted, err := checkLocal(s[:at])
	if err != nil {
		return Address{}, err
	}
	if err := checkDomain(s[at+1:]); err != nil {
		return Address{}, err
	}
	return newAddress(s, at, quoted), nil
}

// ParseReversePath validates s as an envelope sender (SES mail.source). An empty s or exactly "<>" is the
// null reverse-path (design §2.2).
//
// Senders get only the injection and length checks of design §5.3, not the recipient grammar: real senders
// include address literals and non-RFC dot-strings, and rejecting one would send deliverable mail to the
// DLQ. The forbidden characters are the same as for [Parse]; an ASCII space is allowed only inside a quoted
// local part, and the value needs a non-empty local part and domain around its last '@'. Private-use,
// unassigned and noncharacter code points are allowed: a sender never selects a mailbox.
func ParseReversePath(s string) (Address, error) {
	if s == "" || s == "<>" {
		return Null(), nil
	}
	if err := checkCommon(s); err != nil {
		return Address{}, err
	}
	at := strings.LastIndexByte(s, '@')
	if at < 0 {
		return Address{}, ErrNoAt
	}
	local, domain := s[:at], s[at+1:]
	quoted := local != "" && local[0] == '"'
	switch {
	case local == "",
		quoted && checkQuoted(local) != nil,
		!quoted && strings.ContainsRune(local, ' '):
		return Address{}, ErrLocalPart
	case domain == "", strings.ContainsRune(domain, ' '):
		return Address{}, ErrDomain
	}
	return newAddress(s, at, quoted), nil
}

func newAddress(s string, at int, quoted bool) Address {
	v := &value{raw: s, at: at, quoted: quoted}
	return Address{func() *value { return v }}
}

// IsValid reports whether a came from [Parse], [ParseReversePath] or [Null], rather than being the zero value.
func (a Address) IsValid() bool { return a.v != nil }

// IsNull reports whether a is the null reverse-path.
func (a Address) IsNull() bool { return a.v != nil && a.v().null }

// Wire returns the raw address for an LMTP MAIL FROM or RCPT TO path, without angle brackets. The null
// reverse-path returns "". It panics on the zero Address. Only internal/lmtp may call it.
func (a Address) Wire() string { return a.get().raw }

// SameWire reports whether a and b are the same address on the wire (design §3.3 dedupe). Both must be valid.
func (a Address) SameWire(b Address) bool {
	av, bv := a.get(), b.get()
	return av.null == bv.null && av.raw == bv.raw
}

func (a Address) get() *value {
	if a.v == nil {
		panic("address: use of the zero Address")
	}
	return a.v()
}

// NeedsSMTPUTF8 reports whether the address contains non-ASCII characters (RFC 6531).
func (a Address) NeedsSMTPUTF8() bool {
	raw := a.get().raw
	for i := range len(raw) {
		if raw[i] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// String returns [Redacted].
func (Address) String() string { return Redacted }

// GoString returns [Redacted], so %#v doesn't print the fields.
func (Address) GoString() string { return Redacted }

// Format prints [Redacted] for every verb and flag, so no fmt path reaches the fields.
func (Address) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// LogValue returns [Redacted].
func (Address) LogValue() slog.Value { return slog.StringValue(Redacted) }

// MarshalText returns [Redacted], so encoders never see the value.
func (Address) MarshalText() ([]byte, error) { return []byte(Redacted), nil }

// Digest returns the first 8 hex characters of SHA-256 over the raw recipient strings joined by NUL (design
// §3.4, h8). It takes strings, not Addresses, because the tag covers every recipient in the notification,
// including those that failed the recipient checks. The order matters and nothing is normalised. The strings are joined
// by NUL, so they must have passed CheckForged; Digest panics on an empty entry or one containing NUL, either of
// which would let two different lists share a digest.
func Digest(raw []string) string {
	h := sha256.New()
	for i, s := range raw {
		if s == "" || strings.IndexByte(s, 0) >= 0 {
			panic("address: Digest input is empty or contains NUL")
		}
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(s))
	}
	return hex.EncodeToString(h.Sum(nil))[:8]
}

// CheckForged returns ErrEmpty, ErrInvalidUTF8 or ErrForbidden when s holds something no SMTP session can put
// in an address: it's empty, it isn't valid UTF-8, or it contains a character of design §5.3 (a control, DEL,
// '<', '>', a Unicode space other than ASCII space, a format or a line or paragraph separator character). Length
// isn't considered, so an overlong string with such a character is still reported. A notification with such a
// recipient is forged or corrupt. Anything else, including a string that fails the other Parse checks, returns nil.
func CheckForged(s string) error {
	switch {
	case s == "":
		return ErrEmpty
	case !utf8.ValidString(s):
		return ErrInvalidUTF8
	case strings.ContainsFunc(s, forbidden):
		return ErrForbidden
	}
	return nil
}

// checkCommon applies the checks every address gets: design §5.3 injection and length rules.
func checkCommon(s string) error {
	switch {
	case s == "":
		return ErrEmpty
	case len(s) > maxAddress:
		return ErrTooLong
	case !utf8.ValidString(s):
		return ErrInvalidUTF8
	}
	for _, r := range s {
		if forbidden(r) {
			return ErrForbidden
		}
	}
	return nil
}

// forbidden reports whether r may never appear in an address, quoted or not: C0 and C1 controls, DEL, the
// path delimiters, and non-ASCII space, format and separator characters (invisible or display-altering).
func forbidden(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r == '<', r == '>':
		return true
	case r < utf8.RuneSelf:
		return false
	default:
		return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zs, unicode.Zl, unicode.Zp)
	}
}

// unlisted reports whether r is a non-ASCII code point outside the letter, mark, number, punctuation and
// symbol categories. After [forbidden] has removed controls, format characters and separators, that leaves
// private-use (Co) and unassigned (Cn) code points, noncharacters (U+FDD0..U+FDEF, U+nFFFE, U+nFFFF)
// included. Surrogates (Cs) never get here: they aren't valid UTF-8.
func unlisted(r rune) bool {
	return r >= utf8.RuneSelf && !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S)
}

func checkLocal(local string) (quoted bool, err error) {
	if local == "" || len(local) > maxLocal {
		return false, ErrLocalPart
	}
	if local[0] == '"' {
		return true, checkQuoted(local)
	}
	// Dot-string: atoms separated by single dots.
	for atom := range strings.SplitSeq(local, ".") {
		if atom == "" {
			return false, ErrLocalPart
		}
		for _, r := range atom {
			if !isAtext(r) {
				return false, ErrLocalPart
			}
		}
	}
	return false, nil
}

// checkQuoted validates an RFC 5321 Quoted-string: qtextSMTP or quoted-pairSMTP between DQUOTEs.
// Control characters were already rejected.
func checkQuoted(local string) error {
	if len(local) < 2 || local[len(local)-1] != '"' {
		return ErrLocalPart
	}
	body := local[1 : len(local)-1]
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '\\':
			// quoted-pairSMTP: backslash then any printable ASCII, space included.
			i++
			if i == len(body) || body[i] > 0x7e {
				return ErrLocalPart
			}
		case '"':
			return ErrLocalPart
		}
	}
	return nil
}

// isAtext reports whether r is RFC 5322 atext, extended by RFC 6531 to non-ASCII characters.
func isAtext(r rune) bool {
	switch {
	case r >= utf8.RuneSelf:
		return true
	case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9':
		return true
	default:
		return strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", r)
	}
}

func isLDH(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-'
}

// checkDomain accepts a domain name of LDH labels or U-labels. Address literals are rejected: SES receives
// only for verified domains. The 63-octet label limit applies to the A-label, so it's checked only on ASCII
// labels until IDNA conversion is decided (design §14). Full-width and ideographic dots are rejected: they're
// label separators under IDNA but not here, so they'd silently fail to match.
func checkDomain(domain string) error {
	for label := range strings.SplitSeq(domain, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return ErrDomain
		}
		ascii := true
		for _, r := range label {
			switch {
			case r == '\u3002' || r == '\uff0e' || r == '\uff61':
				return ErrDomain
			case r >= utf8.RuneSelf:
				ascii = false
			case !isLDH(r):
				return ErrDomain
			}
		}
		if ascii && len(label) > maxLabel {
			return ErrDomain
		}
	}
	return nil
}
