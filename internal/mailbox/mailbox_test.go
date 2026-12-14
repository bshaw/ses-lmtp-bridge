// SPDX-License-Identifier: MIT

package mailbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
)

// defaults is the design's default configuration (§3.3, §4) around a small map.
func defaults() Config {
	return Config{
		Mailboxes: []Entry{
			{Source: "alice@example.com", Target: "alice@example.com"},
			{Source: "postmaster@example.com", Target: "alice@example.com"},
			{Source: "bob@example.com", Target: "bob@mail.example.net"},
			{Source: "carol@example.net", Target: "carol@example.net"},
		},
		Domains:        []Entry{{Source: "example.org", Target: "dave@example.com"}},
		Key:            address.KeyOptions{Delimiters: "+"},
		PreserveDetail: true,
		Dedupe:         true,
		Unknown:        DeliverKnown,
	}
}

func mustNew(t *testing.T, c Config) *Map {
	t.Helper()
	m, err := New(c)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return m
}

func recipients(t *testing.T, raw ...string) []Recipient {
	t.Helper()
	rs := make([]Recipient, len(raw))
	for i, s := range raw {
		a, err := address.Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		rs[i] = Recipient{Index: 10 + i, Address: a} // indices offset so they can't be mistaken for positions
	}
	return rs
}

// checkTargets compares targets with want, which maps each expected RCPT TO address to its indices.
// Addresses are compared with SameWire: tests can't call Wire either (design §5.2).
func checkTargets(t *testing.T, got []Target, want map[string][]int) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%d targets, want %d", len(got), len(want))
	}
	for s, indices := range want {
		a, err := address.Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		i := slices.IndexFunc(got, func(tg Target) bool { return tg.Address.SameWire(a) })
		if i < 0 {
			t.Errorf("no target %q", s)
			continue
		}
		if !slices.Equal(got[i].Indices, indices) {
			t.Errorf("target %q has indices %v, want %v", s, got[i].Indices, indices)
		}
	}
}

func TestPolicyNames(t *testing.T) {
	t.Parallel()
	for _, p := range []Policy{DeliverKnown, DLQ, Drop} {
		got, err := ParsePolicy(p.String())
		if err != nil || got != p {
			t.Errorf("ParsePolicy(%q) = %v, %v", p.String(), got, err)
		}
	}
	if DeliverKnown.String() != "deliver_known" || DLQ.String() != "dlq" || Drop.String() != "drop" {
		t.Error("policy names differ from the design (§3.3)")
	}
	for _, s := range []string{"", "DLQ", "deliver-known", "reject", " drop"} {
		if _, err := ParsePolicy(s); !errors.Is(err, ErrPolicy) {
			t.Errorf("ParsePolicy(%q) error = %v, want ErrPolicy", s, err)
		}
	}
	for _, p := range []Policy{0, Drop + 1, 255} {
		if p.String() != "" {
			t.Errorf("Policy(%d).String() = %q, want empty", p, p.String())
		}
	}
}

// Edge case 32: config errors exit start-up and cite entries by index, never by value.
func TestNewErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		change  func(*Config)
		want    error
		section string
		index   int
		field   string
	}{
		{name: "unset policy", change: func(c *Config) { c.Unknown = 0 }, want: ErrPolicy},
		{name: "invalid policy", change: func(c *Config) { c.Unknown = Drop + 1 }, want: ErrPolicy},
		{name: "dot delimiter", change: func(c *Config) { c.Key.Delimiters = "." }, want: ErrDelimiter},
		{name: "letter delimiter", change: func(c *Config) { c.Key.Delimiters = "+x" }, want: ErrDelimiter},
		{name: "at delimiter", change: func(c *Config) { c.Key.Delimiters = "@" }, want: ErrDelimiter},
		{name: "quote delimiter", change: func(c *Config) { c.Key.Delimiters = `"` }, want: ErrDelimiter},
		{name: "repeated delimiter", change: func(c *Config) { c.Key.Delimiters = "+-+" }, want: ErrDelimiter},
		{name: "non-ASCII delimiter", change: func(c *Config) { c.Key.Delimiters = "\u00b1" }, want: ErrDelimiter},
		{name: "empty map", change: func(c *Config) { c.Mailboxes, c.Domains = nil, nil }, want: ErrEmpty},
		{
			name: "bad source", change: func(c *Config) { c.Mailboxes[2].Source = "bob.example.com" },
			want: address.ErrNoAt, section: "mailboxes", index: 2, field: "source",
		},
		{
			name: "empty source", change: func(c *Config) { c.Mailboxes[1].Source = "" },
			want: address.ErrEmpty, section: "mailboxes", index: 1, field: "source",
		},
		{
			name: "source with detail", change: func(c *Config) { c.Mailboxes[3].Source = "carol+x@example.net" },
			want: ErrSourceDetail, section: "mailboxes", index: 3, field: "source",
		},
		{
			name: "duplicate source, case", change: func(c *Config) { c.Mailboxes[3].Source = "Alice@EXAMPLE.com" },
			want: ErrDuplicate, section: "mailboxes", index: 3, field: "source",
		},
		{
			name: "empty target", change: func(c *Config) { c.Mailboxes[1].Target = "" },
			want: address.ErrEmpty, section: "mailboxes", index: 1, field: "target",
		},
		{
			name: "bad target", change: func(c *Config) { c.Mailboxes[0].Target = "alice@[192.0.2.1]" },
			want: address.ErrDomain, section: "mailboxes", index: 0, field: "target",
		},
		{
			name: "quoted target", change: func(c *Config) { c.Mailboxes[2].Target = `"b b"@example.net` },
			want: ErrQuotedTarget, section: "mailboxes", index: 2, field: "target",
		},
		{
			name: "domain source is an address", change: func(c *Config) { c.Domains[0].Source = "x@example.org" },
			want: address.ErrDomain, section: "domains", index: 0, field: "source",
		},
		{
			name: "duplicate domain", change: func(c *Config) {
				c.Domains = append(c.Domains, Entry{Source: "EXAMPLE.org", Target: "bob@example.com"})
			},
			want: ErrDuplicate, section: "domains", index: 1, field: "source",
		},
		{
			name: "bad domain target", change: func(c *Config) { c.Domains[0].Target = "example.com" },
			want: address.ErrNoAt, section: "domains", index: 0, field: "target",
		},
		{
			name: "quoted domain target", change: func(c *Config) { c.Domains[0].Target = `"d d"@example.com` },
			want: ErrQuotedTarget, section: "domains", index: 0, field: "target",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := defaults()
			c.Mailboxes, c.Domains = slices.Clone(c.Mailboxes), slices.Clone(c.Domains)
			tt.change(&c)
			m, err := New(c)
			if m != nil || !errors.Is(err, tt.want) {
				t.Fatalf("New() = %v, %v; want nil, %v", m, err, tt.want)
			}
			checkNoValues(t, err, c)
			var ee *EntryError
			switch {
			case !errors.As(err, &ee):
				if tt.section != "" {
					t.Errorf("error %v isn't an *EntryError", err)
				}
			case ee.Section != tt.section || ee.Index != tt.index || ee.Field != tt.field:
				t.Errorf("EntryError = %s %d %s, want %s %d %s", ee.Section, ee.Index, ee.Field, tt.section, tt.index, tt.field)
			}
		})
	}
}

// checkNoValues fails if err's text contains any configured source or target.
func checkNoValues(t *testing.T, err error, c Config) {
	t.Helper()
	for _, e := range append(c.Mailboxes, c.Domains...) {
		for _, v := range []string{e.Source, e.Target} {
			if v != "" && strings.Contains(err.Error(), v) {
				t.Errorf("error %q contains a configured value", err)
			}
		}
	}
}

func TestEntryErrorText(t *testing.T) {
	t.Parallel()
	c := defaults()
	c.Mailboxes = append(slices.Clone(c.Mailboxes), Entry{Source: "ALICE@example.com", Target: "x@example.com"})
	_, err := New(c)
	if want := "mailbox: mailboxes entry 4 source: duplicates entry 0"; err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
	c = defaults()
	c.Domains = []Entry{{Source: "example.org", Target: "nobody"}}
	_, err = New(c)
	if want := "mailbox: domains entry 0 target: " + address.ErrNoAt.Error(); err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestNewAccepts(t *testing.T) {
	t.Parallel()
	quoted := []Entry{{Source: "q@example.com", Target: `"q q"@example.com`}}
	tests := []struct {
		name   string
		change func(*Config)
	}{
		{name: "defaults", change: func(*Config) {}},
		{name: "mailboxes only", change: func(c *Config) { c.Domains = nil }},
		{name: "domains only", change: func(c *Config) { c.Mailboxes = nil }},
		{name: "every delimiter", change: func(c *Config) { c.Key.Delimiters = delimiterChars }},
		{name: "no subaddressing", change: func(c *Config) { c.Key.Delimiters = "" }},
		{name: "quoted target, detail not kept", change: func(c *Config) { c.Mailboxes, c.PreserveDetail = quoted, false }},
		{name: "quoted target, no subaddressing", change: func(c *Config) { c.Mailboxes, c.Key.Delimiters = quoted, "" }},
		{name: "quoted source", change: func(c *Config) {
			c.Mailboxes = []Entry{{Source: `"a+b"@example.com`, Target: "a@example.com"}}
		}},
		{name: "case-sensitive local parts differ", change: func(c *Config) {
			c.Key.CaseSensitiveLocal = true
			c.Mailboxes = []Entry{{Source: "a@example.com", Target: "a@example.com"}, {Source: "A@example.com", Target: "b@example.com"}}
		}},
		{name: "same name, mailbox and domain", change: func(c *Config) {
			c.Mailboxes = []Entry{{Source: "example.com@example.com", Target: "a@example.com"}}
			c.Domains = []Entry{{Source: "example.com", Target: "a@example.com"}}
		}},
		{name: "drop", change: func(c *Config) { c.Unknown = Drop }},
		{name: "dlq", change: func(c *Config) { c.Unknown = DLQ }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := defaults()
			tt.change(&c)
			mustNew(t, c)
		})
	}
}

// Edge cases 7–10 and 34 (design §9), and the unknown-recipient policies (§3.3).
func TestResolve(t *testing.T) {
	t.Parallel()
	d := func(target int) Result { return Result{Status: Deliver, Target: target} }
	tests := []struct {
		name    string
		change  func(*Config)
		rcpts   []string
		results []Result
		targets map[string][]int
		reject  bool
	}{
		{name: "none", rcpts: nil, results: []Result{}, targets: map[string][]int{}},
		{
			name: "exact", rcpts: []string{"bob@example.com"},
			results: []Result{d(0)}, targets: map[string][]int{"bob@mail.example.net": {10}},
		},
		{
			name: "detail kept (9)", rcpts: []string{"bob+news@example.com"},
			results: []Result{d(0)}, targets: map[string][]int{"bob+news@mail.example.net": {10}},
		},
		{
			name: "detail case kept", rcpts: []string{"bob+NeWs@example.com"},
			results: []Result{d(0)}, targets: map[string][]int{"bob+NeWs@mail.example.net": {10}},
		},
		{
			name: "detail dropped", change: func(c *Config) { c.PreserveDetail = false }, rcpts: []string{"bob+news@example.com"},
			results: []Result{d(0)}, targets: map[string][]int{"bob@mail.example.net": {10}},
		},
		{
			name: "no subaddressing", change: func(c *Config) { c.Key.Delimiters = "" }, rcpts: []string{"bob+news@example.com"},
			results: []Result{{Status: Unknown, Target: -1}}, targets: map[string][]int{},
		},
		{
			name: "other delimiter", change: func(c *Config) { c.Key.Delimiters = "-" }, rcpts: []string{"bob-news@example.com", "bob+news@example.com"},
			results: []Result{d(0), {Status: Unknown, Target: -1}}, targets: map[string][]int{"bob-news@mail.example.net": {10}},
		},
		{
			name: "first delimiter cuts", change: func(c *Config) { c.Key.Delimiters = "+-" }, rcpts: []string{"bob-a+b@example.com"},
			results: []Result{d(0)}, targets: map[string][]int{"bob-a+b@mail.example.net": {10}},
		},
		{
			name: "case-insensitive (10)", rcpts: []string{"BOB@Example.COM"},
			results: []Result{d(0)}, targets: map[string][]int{"bob@mail.example.net": {10}},
		},
		{
			name: "case-sensitive local part", change: func(c *Config) { c.Key.CaseSensitiveLocal = true },
			rcpts:   []string{"BOB@Example.COM", "bob@EXAMPLE.com"},
			results: []Result{{Status: Unknown, Target: -1}, d(0)}, targets: map[string][]int{"bob@mail.example.net": {11}},
		},
		{
			name: "only ASCII folded", rcpts: []string{"bo\u0392@example.com", "\u212aarol@example.net"},
			results: []Result{{Status: Unknown, Target: -1}, {Status: Unknown, Target: -1}}, targets: map[string][]int{},
		},
		{
			name: "domain catch-all", rcpts: []string{"anyone+x@Example.ORG", "x@sub.example.org"},
			results: []Result{d(0), {Status: Unknown, Target: -1}}, targets: map[string][]int{"dave+x@example.com": {10}},
		},
		{
			name: "mailbox beats domain", change: func(c *Config) {
				c.Mailboxes = append(slices.Clone(c.Mailboxes), Entry{Source: "eve@example.org", Target: "eve@example.com"})
			},
			rcpts:   []string{"eve@example.org", "frank@example.org"},
			results: []Result{d(0), d(1)}, targets: map[string][]int{"eve@example.com": {10}, "dave@example.com": {11}},
		},
		{
			name: "all unknown, deliver_known (7)", rcpts: []string{"x@example.com", "y@example.net"},
			results: []Result{{Status: Unknown, Target: -1}, {Status: Unknown, Target: -1}}, targets: map[string][]int{},
		},
		{
			name: "all unknown, dlq (7)", change: func(c *Config) { c.Unknown = DLQ }, rcpts: []string{"x@example.com"},
			results: []Result{{Status: Unknown, Target: -1}}, targets: map[string][]int{}, reject: true,
		},
		{
			name: "all unknown, drop", change: func(c *Config) { c.Unknown = Drop }, rcpts: []string{"x@example.com"},
			results: []Result{{Status: Dropped, Target: -1}}, targets: map[string][]int{},
		},
		{
			name: "mixed, deliver_known (8)", rcpts: []string{"x@example.com", "carol@example.net"},
			results: []Result{{Status: Unknown, Target: -1}, d(0)}, targets: map[string][]int{"carol@example.net": {11}},
		},
		{
			name: "mixed, dlq (8)", change: func(c *Config) { c.Unknown = DLQ },
			rcpts:   []string{"carol@example.net", "x@example.com", "alice@example.com"},
			results: []Result{{Status: Withheld, Target: -1}, {Status: Unknown, Target: -1}, {Status: Withheld, Target: -1}}, targets: map[string][]int{}, reject: true,
		},
		{
			name: "all known, dlq", change: func(c *Config) { c.Unknown = DLQ }, rcpts: []string{"carol@example.net"},
			results: []Result{d(0)}, targets: map[string][]int{"carol@example.net": {10}},
		},
		{
			name: "mixed, drop (8)", change: func(c *Config) { c.Unknown = Drop }, rcpts: []string{"x@example.com", "carol@example.net"},
			results: []Result{{Status: Dropped, Target: -1}, d(0)}, targets: map[string][]int{"carol@example.net": {11}},
		},
		{
			name: "aliases share a target (34)", rcpts: []string{"postmaster@example.com", "carol@example.net", "alice@example.com"},
			results: []Result{d(0), d(1), d(0)}, targets: map[string][]int{"alice@example.com": {10, 12}, "carol@example.net": {11}},
		},
		{
			name: "same recipient twice (34)", rcpts: []string{"alice@example.com", "ALICE@example.com", "alice@example.com"},
			results: []Result{d(0), d(0), d(0)}, targets: map[string][]int{"alice@example.com": {10, 11, 12}},
		},
		{
			name: "different details, different targets", rcpts: []string{"alice+a@example.com", "alice+b@example.com", "postmaster+a@example.com"},
			results: []Result{d(0), d(1), d(0)}, targets: map[string][]int{"alice+a@example.com": {10, 12}, "alice+b@example.com": {11}},
		},
		{
			name: "detail case distinguishes targets", rcpts: []string{"alice+a@example.com", "alice+A@example.com"},
			results: []Result{d(0), d(1)}, targets: map[string][]int{"alice+a@example.com": {10}, "alice+A@example.com": {11}},
		},
		{
			name: "detail too long", change: func(c *Config) {
				c.Mailboxes = []Entry{{Source: "a@example.com", Target: strings.Repeat("t", 63) + "@example.com"}}
			},
			rcpts:   []string{"a+x@example.com", "a@example.com"},
			results: []Result{{Status: DetailTooLong, Target: -1}, d(0)}, targets: map[string][]int{strings.Repeat("t", 63) + "@example.com": {11}},
		},
		{
			name: "detail too long, dlq", change: func(c *Config) {
				c.Unknown = DLQ
				c.Mailboxes = []Entry{{Source: "a@example.com", Target: strings.Repeat("t", 63) + "@example.com"}}
			},
			rcpts:   []string{"a+x@example.com", "b@example.com"},
			results: []Result{{Status: DetailTooLong, Target: -1}, {Status: Unknown, Target: -1}}, targets: map[string][]int{}, reject: true,
		},
		{
			name: "detail too long isn't unknown, dlq", change: func(c *Config) {
				c.Unknown = DLQ
				c.Mailboxes = []Entry{{Source: "a@example.com", Target: strings.Repeat("t", 63) + "@example.com"}}
			},
			rcpts:   []string{"a+x@example.com", "a@example.com"},
			results: []Result{{Status: DetailTooLong, Target: -1}, d(0)}, targets: map[string][]int{strings.Repeat("t", 63) + "@example.com": {11}},
		},
		{
			name: "U-label domain matches only itself", change: func(c *Config) {
				c.Domains = []Entry{{Source: "b\u00fccher.example", Target: "dave@example.com"}}
			},
			rcpts:   []string{"x@B\u00fcCHER.example", "y@B\u00dccher.example", "z@xn--bcher-kva.example"},
			results: []Result{d(0), {Status: Unknown, Target: -1}, {Status: Unknown, Target: -1}}, targets: map[string][]int{"dave@example.com": {10}},
		},
		{
			name: "quoted recipient has no detail", change: func(c *Config) {
				c.Mailboxes = []Entry{{Source: `"a+b"@example.com`, Target: "a@example.com"}}
			},
			rcpts:   []string{`"a+b"@example.com`, `"a"@example.com`},
			results: []Result{d(0), {Status: Unknown, Target: -1}}, targets: map[string][]int{"a@example.com": {10}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := defaults()
			if tt.change != nil {
				tt.change(&c)
			}
			p := mustNew(t, c).Resolve(recipients(t, tt.rcpts...))
			if !slices.Equal(p.Results, tt.results) {
				t.Errorf("Results = %v, want %v", p.Results, tt.results)
			}
			checkTargets(t, p.Targets, tt.targets)
			if p.Reject != tt.reject {
				t.Errorf("Reject = %v, want %v", p.Reject, tt.reject)
			}
		})
	}
}

// Delimiters are exactly the non-alphanumeric atext characters the design lists (§3.3), spelled out here rather than taken
// from delimiterChars so that a character added to or dropped from that constant fails.
func TestDelimiterSet(t *testing.T) {
	t.Parallel()
	const want = "!#$%&'*+-/=?^_`{|}~"
	for b := range 0x80 {
		c := defaults()
		c.Key.Delimiters = string(rune(b))
		_, err := New(c)
		if ok := strings.ContainsRune(want, rune(b)); ok != (err == nil) {
			t.Errorf("delimiter %#x: error = %v, want accepted = %v", b, err, ok)
		}
		if err != nil && !errors.Is(err, ErrDelimiter) {
			t.Errorf("delimiter %#x: error = %v, want ErrDelimiter", b, err)
		}
	}
}

// Without dedupe, every delivered recipient gets its own target, even with the same address.
func TestResolveDedupeOffKeepsDuplicates(t *testing.T) {
	t.Parallel()
	c := defaults()
	c.Dedupe = false
	p := mustNew(t, c).Resolve(recipients(t, "alice@example.com", "alice@example.com"))
	if len(p.Targets) != 2 || p.Results[0].Target != 0 || p.Results[1].Target != 1 {
		t.Fatalf("Targets = %d, Results = %v; want two targets", len(p.Targets), p.Results)
	}
	if !p.Targets[0].Address.SameWire(p.Targets[1].Address) {
		t.Error("targets differ")
	}
}

// Targets are in order of first use. Dedupe ignores the ASCII case of the domain (RFC 5321 §2.4) and sends
// the first form seen, but never the case of the local part.
func TestResolveTargetOrder(t *testing.T) {
	t.Parallel()
	c := defaults()
	c.Mailboxes = []Entry{
		{Source: "a@example.com", Target: "z@EXAMPLE.net"},
		{Source: "b@example.com", Target: "z@example.net"},
		{Source: "c@example.com", Target: "y@example.net"},
		{Source: "d@example.com", Target: "Z@example.net"},
	}
	p := mustNew(t, c).Resolve(recipients(t, "c@example.com", "a@example.com", "b@example.com", "c@example.com", "d@example.com"))
	want := []string{"y@example.net", "z@EXAMPLE.net", "Z@example.net"}
	if len(p.Targets) != len(want) {
		t.Fatalf("%d targets, want %d", len(p.Targets), len(want))
	}
	for i, s := range want {
		if a, _ := address.Parse(s); !p.Targets[i].Address.SameWire(a) {
			t.Errorf("target %d isn't %q", i, s)
		}
	}
	if !slices.Equal(p.Targets[0].Indices, []int{10, 13}) || !slices.Equal(p.Targets[1].Indices, []int{11, 12}) {
		t.Errorf("target indices = %v, %v", p.Targets[0].Indices, p.Targets[1].Indices)
	}
}

// Entry and Config hold configured addresses as strings, so Entry redacts itself (design §5.2).
func TestEntryRedacted(t *testing.T) {
	t.Parallel()
	c := defaults()
	e := c.Mailboxes[0]
	outs := []string{fmt.Sprint(e.LogValue()), e.String(), e.GoString()}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		outs = append(outs, fmt.Sprintf(verb, c), fmt.Sprintf(verb, &c), fmt.Sprintf(verb, e))
	}
	if j, err := json.Marshal(c); err != nil {
		t.Fatal(err)
	} else {
		outs = append(outs, string(j))
	}
	for _, out := range outs {
		for _, leak := range []string{"alice", "postmaster", "bob", "carol", "dave", "example.org"} {
			if strings.Contains(out, leak) {
				t.Errorf("output contains %q: %s", leak, out)
			}
		}
	}
}

// A Plan never prints an address, whatever the verb (design §5.2).
func TestPlanRedacted(t *testing.T) {
	t.Parallel()
	m := mustNew(t, defaults())
	p := m.Resolve(recipients(t, "bob+secret@example.com"))
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		for _, v := range []any{p, &p, m, p.Targets} {
			out := fmt.Sprintf(verb, v)
			for _, leak := range []string{"bob", "secret", "mail.example", "alice", "example.org"} {
				if strings.Contains(out, leak) {
					t.Errorf("%s of %T contains %q: %s", verb, v, leak, out)
				}
			}
		}
	}
}

// Resolve only reads the Map, so concurrent workers can share it (run with -race).
func TestResolveConcurrent(t *testing.T) {
	t.Parallel()
	m := mustNew(t, defaults())
	rs := recipients(t, "alice@example.com", "bob+x@example.com", "x@example.org", "nobody@example.com")
	want := m.Resolve(rs).Results
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				if got := m.Resolve(rs).Results; !slices.Equal(got, want) {
					t.Error("results differ between calls")
					return
				}
			}
		})
	}
	wg.Wait()
}
