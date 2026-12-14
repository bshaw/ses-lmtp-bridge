// SPDX-License-Identifier: MIT

package address

import (
	"errors"
	"strings"
	"testing"
)

var defaultOpts = KeyOptions{Delimiters: "+"}

func key(t *testing.T, s string, o KeyOptions) Key {
	t.Helper()
	k, _ := mustParse(t, s).Key(o)
	return k
}

func detailOf(t *testing.T, s string) Detail {
	t.Helper()
	_, d := mustParse(t, s).Key(defaultOpts)
	if d.IsZero() {
		t.Fatal("no detail")
	}
	return d
}

// Edge cases 9 and 10 (design §9): detail is stripped for the lookup; ASCII case is ignored.
func TestKeyMatches(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		a, b  string
		opts  KeyOptions
		equal bool
	}{
		{name: "same", a: "alice@example.com", b: "alice@example.com", opts: defaultOpts, equal: true},
		{name: "local case", a: "ALICE@example.com", b: "alice@example.com", opts: defaultOpts, equal: true},
		{name: "local case Z", a: "Zed@example.com", b: "zed@example.com", opts: defaultOpts, equal: true},
		{name: "domain case", a: "alice@EXAMPLE.com", b: "alice@example.com", opts: defaultOpts, equal: true},
		{
			name: "case sensitive local", a: "Alice@example.com", b: "alice@example.com",
			opts: KeyOptions{CaseSensitiveLocal: true}, equal: false,
		},
		{
			name: "case sensitive local, domain case", a: "alice@EXAMPLE.com", b: "alice@example.com",
			opts: KeyOptions{CaseSensitiveLocal: true}, equal: true,
		},
		{name: "detail stripped", a: "alice+news@example.com", b: "alice@example.com", opts: defaultOpts, equal: true},
		{name: "first delimiter", a: "alice+a+b@example.com", b: "alice@example.com", opts: defaultOpts, equal: true},
		{
			name: "delimiter set", a: "alice-news@example.com", b: "alice@example.com",
			opts: KeyOptions{Delimiters: "+-"}, equal: true,
		},
		{name: "other delimiter kept", a: "alice-news@example.com", b: "alice@example.com", opts: defaultOpts},
		{name: "subaddressing off", a: "alice+news@example.com", b: "alice@example.com"},
		{name: "local/domain boundary", a: "ab@c.example", b: "a@bc.example", opts: defaultOpts},
		{name: "different local", a: "alice@example.com", b: "bob@example.com", opts: defaultOpts},
		{name: "different domain", a: "alice@example.com", b: "alice@example.net", opts: defaultOpts},
		// Only ASCII is folded (design §14 open): Unicode lowercasing would map KELVIN SIGN onto k.
		{name: "kelvin sign", a: "\u212aate@example.com", b: "kate@example.com", opts: defaultOpts},
		{name: "dotted capital I", a: "\u0130nfo@example.com", b: "info@example.com", opts: defaultOpts},
		{name: "utf8 local case", a: "JOS\u00c9@example.com", b: "jos\u00c9@example.com", opts: defaultOpts, equal: true},
		{name: "utf8 not folded", a: "jos\u00c9@example.com", b: "jos\u00e9@example.com", opts: defaultOpts},
		{name: "utf8 domain not folded", a: "a@B\u00dcCHER.example", b: "a@b\u00fccher.example", opts: defaultOpts},
		{name: "no a-label conversion yet", a: "a@b\u00fccher.example", b: "a@xn--bcher-kva.example", opts: defaultOpts},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := key(t, tt.a, tt.opts) == key(t, tt.b, tt.opts); got != tt.equal {
				t.Errorf("keys equal = %t, want %t", got, tt.equal)
			}
		})
	}
}

// A quoted local part, or one starting with a delimiter, has no detail and keys the same with or without
// subaddressing.
func TestKeyNoDetail(t *testing.T) {
	t.Parallel()
	for _, s := range []string{`"alice+x"@example.com`, "+alice@example.com", "alice@example.com"} {
		a := mustParse(t, s)
		k, d := a.Key(defaultOpts)
		if !d.IsZero() {
			t.Errorf("%d: detail cut", len(s))
		}
		if k2, _ := a.Key(KeyOptions{}); k != k2 {
			t.Errorf("%d: delimiters changed the key", len(s))
		}
	}
}

func TestDomainKey(t *testing.T) {
	t.Parallel()
	a := mustParse(t, "alice@Example.com")
	if a.DomainKey() != mustParse(t, "bob+x@example.COM").DomainKey() {
		t.Error("same domain, different keys")
	}
	if a.DomainKey() == mustParse(t, "alice@example.net").DomainKey() {
		t.Error("different domains, same key")
	}
	// A domain key never equals an address key, whatever the local part.
	for _, s := range []string{"alice@example.com", "example.com@example.com", `""@example.com`} {
		if key(t, s, defaultOpts) == a.DomainKey() {
			t.Errorf("domain key equals the key of a %d-octet address", len(s))
		}
	}
	if Null().DomainKey() != (Key{}) {
		t.Error("null DomainKey isn't zero")
	}
}

func TestKeyNull(t *testing.T) {
	t.Parallel()
	k, d := Null().Key(defaultOpts)
	if k != (Key{}) || !d.IsZero() {
		t.Error("null Key isn't zero")
	}
	if key(t, "a@example.com", defaultOpts) == (Key{}) {
		t.Error("a real key is zero")
	}
}

func TestWithDetail(t *testing.T) {
	t.Parallel()
	_, dash := mustParse(t, "alice-news@example.com").Key(KeyOptions{Delimiters: "+-"})
	bob := mustParse(t, "bob@example.net")
	longDomain := mustParse(t, "b@"+strings.Repeat("c", 63)+"."+strings.Repeat("d", 63)+"."+
		strings.Repeat("e", 63)+"."+strings.Repeat("f", 58))
	tests := []struct {
		name    string
		target  Address
		detail  Detail
		want    string
		wantErr error
	}{
		{name: "plus", target: bob, detail: detailOf(t, "alice+news@example.com"), want: "bob+news@example.net"},
		{name: "detail case kept", target: bob, detail: detailOf(t, "Alice+NeWs@example.com"), want: "bob+NeWs@example.net"},
		{name: "original delimiter", target: bob, detail: dash, want: "bob-news@example.net"},
		{name: "no detail", target: bob, detail: Detail{}, want: "bob@example.net"},
		{name: "no detail, quoted", target: mustParse(t, `"b b"@example.net`), detail: Detail{}, want: `"b b"@example.net`},
		{name: "quoted target", target: mustParse(t, `"b b"@example.net`), detail: detailOf(t, "a+x@example.com"), wantErr: ErrDetailTarget},
		{
			name: "local at limit", target: mustParse(t, strings.Repeat("b", 62)+"@example.net"),
			detail: detailOf(t, "a+x@example.com"), want: strings.Repeat("b", 62) + "+x@example.net",
		},
		{
			name: "local over limit", target: mustParse(t, strings.Repeat("b", 63)+"@example.net"),
			detail: detailOf(t, "a+x@example.com"), wantErr: ErrDetailTooLong,
		},
		{name: "address at limit", target: longDomain, detail: detailOf(t, "a+x@example.com"), want: "b+x" + longDomain.Wire()[1:]},
		{name: "address over limit", target: longDomain, detail: detailOf(t, "a+xy@example.com"), wantErr: ErrDetailTooLong},
		{
			name: "lenient target revalidated", target: mustReversePath(t, "a..b@example.net"),
			detail: detailOf(t, "a+x@example.com"), wantErr: ErrLocalPart,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.target.WithDetail(tt.detail)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("WithDetail() error = %v, want %v", err, tt.wantErr)
			}
			if err != nil {
				if got.IsValid() {
					t.Error("an error with a valid Address")
				}
				return
			}
			if got.Wire() != tt.want {
				t.Errorf("WithDetail() = %q, want %q", got.Wire(), tt.want)
			}
		})
	}
}

func mustReversePath(t *testing.T, s string) Address {
	t.Helper()
	a, err := ParseReversePath(s)
	if err != nil {
		t.Fatalf("ParseReversePath: %v", err)
	}
	return a
}

func TestParseDomainKey(t *testing.T) {
	t.Parallel()
	labels := strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + "." + strings.Repeat("e", 63) + "."
	atLimit := labels + strings.Repeat("f", 60) // 252 octets: a one-octet local part and '@' make 254
	for _, s := range []string{"example.com", "EXAMPLE.Com", "xn--bcher-kva.example", "b\u00fccher.example", atLimit} {
		k, err := ParseDomainKey(s)
		if err != nil {
			t.Errorf("ParseDomainKey(%q) error = %v", s, err)
			continue
		}
		if want := mustParse(t, "a@"+s).DomainKey(); k != want {
			t.Errorf("ParseDomainKey(%q) differs from DomainKey", s)
		}
		if k == key(t, "a@"+s, defaultOpts) {
			t.Errorf("ParseDomainKey(%q) equals an address key", s)
		}
	}
	if k, _ := ParseDomainKey("Example.COM"); k != mustParse(t, "bob@example.com").DomainKey() {
		t.Error("domain case not folded")
	}
	tests := []struct {
		s    string
		want error
	}{
		{"", ErrEmpty},
		{labels + strings.Repeat("f", 61), ErrTooLong},
		{strings.Repeat("a", 255), ErrTooLong},
		{"example.com\r", ErrForbidden},
		{"exa<mple.com", ErrForbidden},
		{"\xffexample.com", ErrInvalidUTF8},
		{"ex\U000f0000ample.com", ErrCodePoint},
		{"a@example.com", ErrDomain},
		{"@example.com", ErrDomain},
		{"example..com", ErrDomain},
		{".example.com", ErrDomain},
		{"-example.com", ErrDomain},
		{"[192.0.2.1]", ErrDomain},
		{"example\u3002com", ErrDomain},
		{strings.Repeat("a", 64) + ".com", ErrDomain},
	}
	for _, tt := range tests {
		k, err := ParseDomainKey(tt.s)
		if !errors.Is(err, tt.want) {
			t.Errorf("ParseDomainKey(%d octets) error = %v, want %v", len(tt.s), err, tt.want)
		}
		if k != (Key{}) {
			t.Errorf("ParseDomainKey(%d octets) returned a key with an error", len(tt.s))
		}
	}
}

func TestAcceptsDetail(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{"bob@example.net": true, "b.b@example.net": true, `"b b"@example.net`: false, `"bob"@example.net`: false} {
		if got := mustParse(t, s).AcceptsDetail(); got != want {
			t.Errorf("AcceptsDetail(%q) = %v, want %v", s, got, want)
		}
	}
	if Null().AcceptsDetail() {
		t.Error("null AcceptsDetail")
	}
}
