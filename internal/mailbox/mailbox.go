// SPDX-License-Identifier: MIT

// Package mailbox resolves envelope recipients to LMTP RCPT TO addresses (design §3.3): the explicit
// mailbox map, the optional per-domain catch-alls, subaddress handling, the unknown-recipient policy and
// dedupe.
//
// The package is pure. Package config reads the map and the settings and passes them to [New], which
// validates them once at start-up; package bridge calls [Map.Resolve] for the recipients of each attempt and
// records the outcome. Nothing here reads tags or talks to LMTP.
//
// Addresses stay inside [address.Address], [address.Key] and [address.Detail], which redact themselves.
// Errors cite map entries by section and index, never by value (design §3.3, edge case 32).
package mailbox

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
)

// Policy is the unknown-recipient policy: what happens to a recipient that neither the mailbox map nor a
// domain catch-all knows. The zero value is invalid, so an unset policy fails [New] instead of silently
// picking one; package config supplies the default, [DeliverKnown].
type Policy uint8

// Policies.
const (
	_ Policy = iota
	// DeliverKnown delivers the known recipients; each unknown one is a permanent failure (DLQ remainder,
	// reason unknown_recipient).
	DeliverKnown
	// DLQ delivers nothing if any recipient is unknown: the whole message goes to the DLQ with reason
	// unknown_recipient.
	DLQ
	// Drop drops unknown recipients (dropped_by_policy) and delivers the rest. Discouraged.
	Drop
)

var policyNames = [...]string{DeliverKnown: "deliver_known", DLQ: "dlq", Drop: "drop"}

// String returns the policy's configuration name, or "" for an invalid policy.
func (p Policy) String() string {
	if int(p) < len(policyNames) {
		return policyNames[p]
	}
	return ""
}

// ParsePolicy returns the policy with configuration name s: deliver_known, dlq or drop.
func ParsePolicy(s string) (Policy, error) {
	for p, name := range policyNames {
		if name != "" && name == s {
			return Policy(p), nil
		}
	}
	return 0, ErrPolicy
}

// Errors from [New] and [ParsePolicy]. A map entry's error is an [*EntryError] wrapping one of these or an
// address parse error.
var (
	ErrPolicy       = errors.New("mailbox: unknown recipient policy must be deliver_known, dlq or drop")
	ErrDelimiter    = errors.New("mailbox: subaddress delimiters must be distinct characters from !#$%&'*+-/=?^_`{|}~")
	ErrEmpty        = errors.New("mailbox: the map has no mailboxes and no domains")
	ErrSourceDetail = errors.New("mailbox: source has a subaddress detail, so no recipient can match it")
	ErrQuotedTarget = errors.New("mailbox: target has a quoted local part, which can't take a detail")
	ErrDuplicate    = errors.New("mailbox: source duplicates an earlier entry")
)

// delimiterChars are the characters allowed as subaddress delimiters: the non-alphanumeric RFC 5322 atext characters. Letters
// and digits would cut ordinary local parts, and '.' isn't atext on its own (a local part can't end with it).
const delimiterChars = "!#$%&'*+-/=?^_`{|}~"

// Entry is one map entry as configured: a recipient address (in Config.Mailboxes) or a domain (in
// Config.Domains), and the address to deliver to.
//
// Entry redacts itself like [address.Address], so a Config printed or logged by mistake shows no address.
type Entry struct {
	Source string
	Target string
}

// String returns [address.Redacted].
func (Entry) String() string { return address.Redacted }

// GoString returns [address.Redacted].
func (Entry) GoString() string { return address.Redacted }

// Format prints [address.Redacted] for every verb.
func (Entry) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(address.Redacted)) }

// LogValue returns [address.Redacted].
func (Entry) LogValue() slog.Value { return slog.StringValue(address.Redacted) }

// MarshalText returns [address.Redacted].
func (Entry) MarshalText() ([]byte, error) { return []byte(address.Redacted), nil }

// Config is everything [New] needs. Package config supplies every default; nothing here has one.
type Config struct {
	Mailboxes []Entry // exact recipients
	Domains   []Entry // per-domain catch-alls, consulted only when no mailbox matches
	// Key sets local-part case sensitivity and the subaddress delimiters (design default "+").
	Key address.KeyOptions
	// PreserveDetail re-attaches a recipient's detail to the target (design default true).
	PreserveDetail bool
	// Dedupe delivers once to each distinct RCPT TO address (design default true).
	Dedupe bool
	// Unknown is the unknown-recipient policy (design default DeliverKnown).
	Unknown Policy
}

// EntryError reports an invalid map entry by section ("mailboxes" or "domains"), its zero-based index there
// and the field at fault, never by value.
type EntryError struct {
	Section string
	Index   int
	Field   string // "source" or "target"
	// Other is the index of the earlier entry in the same section that this one duplicates, for ErrDuplicate.
	Other int
	Err   error
}

func (e *EntryError) Error() string {
	s := "mailbox: " + e.Section + " entry " + strconv.Itoa(e.Index) + " " + e.Field
	if errors.Is(e.Err, ErrDuplicate) {
		return s + ": duplicates entry " + strconv.Itoa(e.Other)
	}
	return s + ": " + e.Err.Error()
}

func (e *EntryError) Unwrap() error { return e.Err }

// Map is a validated mailbox map. It's safe for concurrent use: Resolve only reads it.
type Map struct {
	mailboxes map[address.Key]address.Address
	domains   map[address.Key]address.Address
	key       address.KeyOptions
	preserve  bool
	dedupe    bool
	unknown   Policy
}

// New validates c and builds the map (design §3.3): every source and target must parse, no source may carry
// a detail or repeat an earlier one once normalised, and with PreserveDetail no target may have a quoted
// local part. It returns the first error, citing the entry by index.
func New(c Config) (*Map, error) {
	if c.Unknown.String() == "" {
		return nil, ErrPolicy
	}
	if err := checkDelimiters(c.Key.Delimiters); err != nil {
		return nil, err
	}
	if len(c.Mailboxes) == 0 && len(c.Domains) == 0 {
		return nil, ErrEmpty
	}
	m := &Map{
		mailboxes: make(map[address.Key]address.Address, len(c.Mailboxes)),
		domains:   make(map[address.Key]address.Address, len(c.Domains)),
		key:       c.Key,
		preserve:  c.PreserveDetail && c.Key.Delimiters != "",
		dedupe:    c.Dedupe,
		unknown:   c.Unknown,
	}
	if err := m.add("mailboxes", c.Mailboxes, m.mailboxes, m.mailboxKey); err != nil {
		return nil, err
	}
	if err := m.add("domains", c.Domains, m.domains, address.ParseDomainKey); err != nil {
		return nil, err
	}
	return m, nil
}

func checkDelimiters(d string) error {
	for i := range len(d) {
		if !strings.Contains(delimiterChars, d[i:i+1]) || strings.IndexByte(d[i+1:], d[i]) >= 0 {
			return ErrDelimiter
		}
	}
	return nil
}

func (m *Map) mailboxKey(s string) (address.Key, error) {
	a, err := address.Parse(s)
	if err != nil {
		return address.Key{}, err
	}
	k, d := a.Key(m.key)
	if !d.IsZero() {
		return address.Key{}, ErrSourceDetail
	}
	return k, nil
}

func (m *Map) add(section string, entries []Entry, into map[address.Key]address.Address,
	keyOf func(string) (address.Key, error),
) error {
	first := make(map[address.Key]int, len(entries))
	for i, e := range entries {
		k, err := keyOf(e.Source)
		if err != nil {
			return &EntryError{Section: section, Index: i, Field: "source", Err: err}
		}
		if j, dup := first[k]; dup {
			return &EntryError{Section: section, Index: i, Field: "source", Other: j, Err: ErrDuplicate}
		}
		first[k] = i
		t, err := address.Parse(e.Target)
		if err != nil {
			return &EntryError{Section: section, Index: i, Field: "target", Err: err}
		}
		if m.preserve && !t.AcceptsDetail() {
			return &EntryError{Section: section, Index: i, Field: "target", Err: ErrQuotedTarget}
		}
		into[k] = t
	}
	return nil
}

// Recipient is one recipient to resolve: its index in the notification's receipt.recipients and its parsed
// address.
type Recipient struct {
	Index   int
	Address address.Address
}

// Status is what Resolve decided for one recipient.
type Status uint8

// Statuses. The zero value is invalid, so a Result that was never set is visible.
const (
	_ Status = iota
	// Deliver: send to Plan.Targets[Result.Target].
	Deliver
	// Unknown: no mailbox or domain matches, under DeliverKnown or DLQ. A permanent failure, reason
	// unknown_recipient.
	Unknown
	// Dropped: no mailbox or domain matches, under Drop. dropped_by_policy.
	Dropped
	// Withheld: known, but another recipient is unknown under DLQ, so nothing is delivered (Plan.Reject).
	Withheld
	// DetailTooLong: the target with the recipient's detail re-attached is over the RFC 5321 limits. A
	// permanent failure, reason bad_recipient: nothing else is a faithful delivery.
	DetailTooLong
)

// Result is Resolve's decision for one recipient.
type Result struct {
	Status Status
	// Target is the index into Plan.Targets when Status is Deliver, and -1 for every other status, so a
	// caller that skips the Status check fails instead of crediting the recipient with another's outcome.
	Target int
}

// Target is one RCPT TO address and every recipient delivered by delivering to it: more than one only when
// dedupe merged recipients (design §3.3). Once Address is delivered, every index in Indices counts as
// delivered and is persisted in the same tag write.
type Target struct {
	Address address.Address
	Indices []int // notification indices, in input order
}

// Plan is the outcome of Resolve.
type Plan struct {
	// Results holds one entry per input recipient, in input order.
	Results []Result
	// Targets lists the distinct RCPT TO addresses in order of first use. It's empty when Reject is set.
	Targets []Target
	// Reject is set under DLQ when any recipient is unknown: deliver nothing and send the whole message to
	// the DLQ with reason unknown_recipient.
	Reject bool
}

// Resolve resolves the recipients of one attempt. The bridge passes only the recipients still pending: not
// those the progress tag marks delivered and not those that failed the recipient checks (design §3.2), so
// dedupe applies within the attempt. Each Address must be valid.
func (m *Map) Resolve(rs []Recipient) Plan {
	p := Plan{Results: make([]Result, len(rs))}
	addrs := make([]address.Address, len(rs))
	for i, r := range rs {
		p.Results[i].Target = -1
		k, d := r.Address.Key(m.key)
		t, ok := m.mailboxes[k]
		if !ok {
			t, ok = m.domains[r.Address.DomainKey()]
		}
		switch {
		case !ok && m.unknown == Drop:
			p.Results[i].Status = Dropped
		case !ok:
			p.Results[i].Status = Unknown
			p.Reject = p.Reject || m.unknown == DLQ
		default:
			if m.preserve {
				var err error
				// The target is a validated unquoted dot-string and d was cut from one at an atext
				// delimiter, so the join is still a valid dot-string: only the length checks can fail.
				// Revisit this mapping if WithDetail gains other errors.
				if t, err = t.WithDetail(d); err != nil {
					p.Results[i].Status = DetailTooLong
					continue
				}
			}
			p.Results[i].Status = Deliver
			addrs[i] = t
		}
	}
	if p.Reject {
		for i := range p.Results {
			if p.Results[i].Status == Deliver {
				p.Results[i].Status = Withheld
			}
		}
		return p
	}
	p.Targets = m.group(rs, p.Results, addrs)
	return p
}

// group fills in Result.Target and returns the targets. With dedupe, recipients whose RCPT TO addresses are
// the same, apart from the ASCII case of the domain (RFC 5321 §2.4), share one target, sent as the first of
// them. The local part, detail included, must match exactly: the server may treat its case as significant.
func (m *Map) group(rs []Recipient, results []Result, addrs []address.Address) []Target {
	var targets []Target
	seen := make(map[address.Key]int) // dedupe key → index into targets
	for i := range results {
		if results[i].Status != Deliver {
			continue
		}
		if m.dedupe {
			k, _ := addrs[i].Key(address.KeyOptions{CaseSensitiveLocal: true})
			if j, ok := seen[k]; ok {
				results[i].Target = j
				targets[j].Indices = append(targets[j].Indices, rs[i].Index)
				continue
			}
			seen[k] = len(targets)
		}
		results[i].Target = len(targets)
		targets = append(targets, Target{Address: addrs[i], Indices: []int{rs[i].Index}})
	}
	return targets
}
