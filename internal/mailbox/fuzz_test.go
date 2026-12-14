// SPDX-License-Identifier: MIT

package mailbox

import (
	"slices"
	"strings"
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
)

// FuzzResolve checks Resolve's invariants for any recipient list and settings: one result per recipient,
// every delivered index in exactly the target its result names, no two targets alike under dedupe, and the
// unknown-recipient policy applied as §3.3 says.
func FuzzResolve(f *testing.F) {
	f.Add("alice@example.com\npostmaster+x@example.com\nnobody@example.com", uint8(0))
	f.Add("ALICE@example.com\nalice@example.com\nx@example.org\nbob+a@example.com", uint8(1))
	f.Add("a+b@example.org\nA+B@EXAMPLE.ORG\nbob@example.com", uint8(14))
	f.Add("x@example.net", uint8(3))
	f.Add("bob+x@example.com\nbob@example.com", uint8(64))
	f.Add("a+"+strings.Repeat("x", 62)+"@example.org\nalice@example.com", uint8(1)) // DetailTooLong under dlq
	f.Fuzz(func(t *testing.T, list string, flags uint8) {
		c := defaults()
		c.Unknown = Policy(1 + flags%3)
		c.Dedupe = flags&4 == 0
		c.PreserveDetail = flags&8 == 0
		c.Key.CaseSensitiveLocal = flags&16 != 0
		switch {
		case flags&64 != 0:
			c.Key.Delimiters = ""
		case flags&32 != 0:
			c.Key.Delimiters = "+-_"
		}
		m := mustNew(t, c)
		var rs []Recipient
		for i, s := range strings.Split(list, "\n") {
			if a, err := address.Parse(s); err == nil {
				rs = append(rs, Recipient{Index: i, Address: a})
			}
		}
		p := m.Resolve(rs)
		checkPlan(t, c, rs, p)
	})
}

func checkPlan(t *testing.T, c Config, rs []Recipient, p Plan) {
	t.Helper()
	if len(p.Results) != len(rs) {
		t.Fatalf("%d results for %d recipients", len(p.Results), len(rs))
	}
	unknown, delivered := false, 0
	for i, r := range p.Results {
		checkResult(t, c, p, i, r)
		unknown = unknown || r.Status == Unknown
		if r.Status == Deliver {
			delivered++
			if !slices.Contains(p.Targets[r.Target].Indices, rs[i].Index) {
				t.Fatalf("result %d names a target without its index", i)
			}
		}
	}
	if p.Reject != (unknown && c.Unknown == DLQ) {
		t.Fatalf("Reject = %v with unknown = %v under %s", p.Reject, unknown, c.Unknown)
	}
	n := 0
	for j, tg := range p.Targets {
		if len(tg.Indices) == 0 {
			t.Fatalf("target %d is empty", j)
		}
		n += len(tg.Indices)
		for k := range j {
			if c.Dedupe && dedupeKey(tg.Address) == dedupeKey(p.Targets[k].Address) {
				t.Fatalf("targets %d and %d are the same mailbox under dedupe", k, j)
			}
		}
	}
	if n != delivered {
		t.Fatalf("targets hold %d indices for %d delivered results", n, delivered)
	}
}

// checkResult checks that one result's status is possible under c and p.
func checkResult(t *testing.T, c Config, p Plan, i int, r Result) {
	t.Helper()
	ok := r.Target == -1
	switch r.Status {
	case Deliver:
		ok = r.Target >= 0 && r.Target < len(p.Targets)
	case Unknown:
		ok = ok && c.Unknown != Drop
	case Dropped:
		ok = ok && c.Unknown == Drop
	case Withheld:
		ok = ok && p.Reject
	case DetailTooLong:
		ok = ok && c.PreserveDetail && c.Key.Delimiters != ""
	default:
		ok = false
	}
	if !ok {
		t.Fatalf("result %d: status %d, target %d impossible under %s, reject %v", i, r.Status, r.Target, c.Unknown, p.Reject)
	}
}

// dedupeKey is an independent statement of the dedupe rule: the address with only the domain's case folded.
func dedupeKey(a address.Address) address.Key {
	k, _ := a.Key(address.KeyOptions{CaseSensitiveLocal: true})
	return k
}
