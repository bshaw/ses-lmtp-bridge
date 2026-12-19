// SPDX-License-Identifier: MIT

// Package progress encodes and decodes the per-recipient progress the bridge keeps in S3 object tags (design
// §3.4) and builds the tag sets it writes back.
//
// The package is pure: it reads and returns tag sets, and package objstore moves them to and from S3. A write
// is read-merge-write, because PutObjectTagging replaces the whole set: Merge keeps every tag it doesn't own and
// never clears a delivered bit it can read, so a recipient the tag marks delivered stays delivered
// (invariant 3).
//
// Tag values hold the recipient digest h8. It isn't a secret, but it is never logged (design §5.2), and nothing
// here puts it into an error.
package progress

import (
	"encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// Tag keys the bridge owns.
const (
	// KeyProgress holds `<h8>.<base32 bitmap>` of the delivered indices.
	KeyProgress = "seslmtp-v1"
	// KeyHold marks an object held after a config_conflict; any value counts.
	KeyHold = "seslmtp-hold"
	// KeyState holds StateDelivered under the retain completion policy.
	KeyState = "seslmtp-state"

	// StateDelivered is the only KeyState value the bridge writes or understands.
	StateDelivered = "delivered"
	// holdValue is what AddHold writes.
	holdValue = "1"

	// versionPrefix starts every progress key, current or future. A key with this prefix other than
	// KeyProgress is an unknown version.
	versionPrefix = "seslmtp-v"
)

const (
	// MaxTags is the S3 limit on tags per object.
	MaxTags = 10
	// maxValueLen is the S3 limit on a tag value, in characters.
	maxValueLen = 256
	// digestLen is the length of h8.
	digestLen = 8
	// MaxIndices is the most recipient indices a progress tag can hold: after `<h8>.`, 247 unpadded base32
	// characters carry 154 bytes.
	MaxIndices = (maxValueLen - digestLen - 1) * 5 / 8 * 8
)

// Errors. None of them carries input.
var (
	// ErrConflict means the object's progress tag was written for a different recipient list (another h8):
	// design §3.4 config_conflict. Merge refuses to overwrite it.
	ErrConflict = errors.New("progress: tag belongs to a different recipient list")
	// ErrCapacity means the tag set would exceed MaxTags: design §3.4 tag_capacity, or hold_failed for
	// AddHold.
	ErrCapacity = errors.New("progress: no room for the tag")
	// ErrDigest means an h8 argument isn't 8 lowercase hex characters.
	ErrDigest = errors.New("progress: malformed digest")
	// ErrSize means a recipient count is outside 1 to MaxIndices.
	ErrSize = errors.New("progress: recipient count out of range")
)

// encoding is unpadded standard base32. The decoder ignores CR and LF and accepts non-zero trailing bits, so
// decode re-encodes to reject every non-canonical form.
var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Tag is one S3 object tag. Its values can hold h8 and foreign data, so it prints as [tag] (design §5.2).
type Tag struct {
	Key, Value string
}

// String returns a fixed placeholder.
func (Tag) String() string { return redacted }

// GoString returns a fixed placeholder.
func (Tag) GoString() string { return redacted }

// Format writes a fixed placeholder whatever the verb.
func (Tag) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// LogValue returns a fixed placeholder.
func (Tag) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText returns a fixed placeholder.
func (Tag) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// redacted is how a Tag prints.
const redacted = "[tag]"

// Set is a set of recipient indices in [0, Len()). Index i is bit 7-(i%8) of byte i/8, so each base32
// character of the tag covers five indices in order. The zero Set has length 0 and can't hold an index.
type Set struct {
	n int
	b []byte
}

// NewSet returns an empty set for n recipients, 1 ≤ n ≤ MaxIndices.
func NewSet(n int) (Set, error) {
	if n < 1 || n > MaxIndices {
		return Set{}, ErrSize
	}
	return Set{n: n, b: make([]byte, (n+7)/8)}, nil
}

// Len returns the number of recipients the set covers.
func (s Set) Len() int { return s.n }

// Has reports whether index i is in the set. An index out of range isn't.
func (s Set) Has(i int) bool {
	return i >= 0 && i < s.n && s.b[i/8]&(0x80>>(i%8)) != 0
}

// Add puts index i in the set. It panics if i is out of range: an index comes from the recipient list the set
// was made for.
func (s Set) Add(i int) {
	if i < 0 || i >= s.n {
		panic("progress: index out of range")
	}
	s.b[i/8] |= 0x80 >> (i % 8)
}

// Count returns the number of indices in the set.
func (s Set) Count() int {
	c := 0
	for i := range s.n {
		if s.Has(i) {
			c++
		}
	}
	return c
}

// Clone returns an independent copy.
func (s Set) Clone() Set {
	return Set{n: s.n, b: append([]byte(nil), s.b...)}
}

// union returns a new set holding both. Both must have the same length.
func (s Set) union(o Set) Set {
	u := s.Clone()
	for i := range u.b {
		u.b[i] |= o.b[i]
	}
	return u
}

// encode returns the progress tag value for digest h8.
func encode(h8 string, s Set) string {
	return h8 + "." + encoding.EncodeToString(s.b)
}

// decode parses a progress tag value. ok is false when the value isn't canonical: a digest that isn't 8
// lowercase hex characters, a missing '.', an empty bitmap (no writer produces one), or base32 that doesn't
// re-encode to the same text.
func decode(v string) (h8 string, bitmap []byte, ok bool) {
	h8, enc, found := strings.Cut(v, ".")
	if !found || !validDigest(h8) || enc == "" {
		return "", nil, false
	}
	b, err := encoding.DecodeString(enc)
	if err != nil || encoding.EncodeToString(b) != enc {
		return "", nil, false
	}
	return h8, b, true
}

// validDigest reports whether s is 8 lowercase hex characters, the form address.Digest returns.
func validDigest(s string) bool {
	if len(s) != digestLen {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Progress is what an object's tags say about one notification.
type Progress struct {
	// Delivered holds the indices the progress tag marks delivered. It's empty unless the tag was readable and
	// its h8 matched.
	Delivered Set
	// Conflict is set when the progress tag was written for another recipient list (design §3.4
	// config_conflict): its h8 differs, readable bitmap or not, or its h8 matches but its bitmap is for another
	// recipient count, which only a digest collision or a wrong n can cause. Nothing may be delivered.
	Conflict bool
	// Unreadable is set when a tag the bridge owns can't be understood: a malformed progress tag, a progress
	// key of an unknown version, a KeyState value other than StateDelivered, or one of the bridge's keys
	// twice. Indices the tag doesn't mark delivered count as pending, and the object is never deleted (design
	// §3.4, §3.7).
	Unreadable bool
	// Held is set when KeyHold is present, whatever its value. The object is never deleted.
	Held bool
	// Retained is set when KeyState is StateDelivered.
	Retained bool
}

// BlocksDeletion reports whether the tags forbid deleting the object, or marking it delivered under retain
// (design §3.7). The caller adds the other condition, a perm_failed index.
func (p Progress) BlocksDeletion() bool { return p.Unreadable || p.Held || p.Conflict }

// Read interprets tags for a notification whose recipient digest is h8 and which has n recipients; whatever the
// tags hold is reported in Progress. Bad arguments are the caller's bug, which sesnotify's checks rule out, so
// they panic: a malformed h8 with ErrDigest, an n outside 1 to MaxIndices with ErrSize.
func Read(tags []Tag, h8 string, n int) Progress {
	if !validDigest(h8) {
		panic(ErrDigest)
	}
	delivered, err := NewSet(n)
	if err != nil {
		panic(err)
	}
	p := Progress{Delivered: delivered}
	seen := map[string]bool{}
	for _, t := range tags {
		if !owned(t.Key) {
			continue
		}
		if seen[t.Key] {
			// S3 doesn't allow it; if it ever happens, every readable copy of the progress tag still counts.
			p.Unreadable = true
		}
		seen[t.Key] = true
		switch t.Key {
		case KeyProgress:
			p.readProgress(t.Value, h8)
		case KeyHold:
			p.Held = true
		case KeyState:
			if t.Value == StateDelivered {
				p.Retained = true
			} else {
				p.Unreadable = true
			}
		default: // a progress key of another version
			p.Unreadable = true
		}
	}
	return p
}

// readProgress decodes the progress tag value v into p.
func (p *Progress) readProgress(v, h8 string) {
	if got, _, found := strings.Cut(v, "."); found && validDigest(got) && got != h8 {
		p.Conflict = true // another list's tag, even if its bitmap is malformed: never overwrite it
		return
	}
	_, bitmap, ok := decode(v)
	switch {
	case !ok:
		p.Unreadable = true
	case len(bitmap) != len(p.Delivered.b) || trailing(bitmap, p.Delivered.n):
		p.Conflict = true
	default:
		for i, b := range bitmap {
			p.Delivered.b[i] |= b
		}
	}
}

// trailing reports whether bitmap has a bit set at an index ≥ n.
func trailing(bitmap []byte, n int) bool {
	if n%8 == 0 {
		return false
	}
	return bitmap[len(bitmap)-1]&(0xff>>(n%8)) != 0
}

// owned reports whether key is one the bridge owns (or a future version of it).
func owned(key string) bool {
	return key == KeyHold || key == KeyState || strings.HasPrefix(key, versionPrefix)
}

// MergeOptions says what Merge adds besides the progress tag.
type MergeOptions struct {
	// Complete adds KeyState=StateDelivered (design §3.7). Set it only under the retain completion policy, and
	// only on the write that completes the message (every index delivered or dropped by policy). Merge leaves
	// KeyState out when the tags block deletion, and never replaces a KeyState it can't read.
	Complete bool
}

// Merge returns the tag set to write after an attempt that leaves the indices in delivered marked delivered,
// for a notification with digest h8. current is the set read just before the write. Every tag the bridge
// doesn't own, KeyHold and any unknown progress version are kept as they are, in order. The progress tag
// becomes the union of delivered and whatever a readable progress tag with the same h8 in current already
// marks delivered, so no delivered bit is ever cleared. A malformed progress tag is replaced: the caller has
// treated its indices as pending (Read). Merge fails with ErrConflict if current's progress tag belongs to
// another recipient list (Progress.Conflict), and with ErrCapacity if the result would exceed MaxTags.
//
// Merge also returns what current says (Read), even with ErrConflict or ErrCapacity: the caller bases its
// completion decision (BlocksDeletion) on this fresh read, not on an earlier one, so a hold or unknown version
// added since is honoured. Bad arguments panic as they do in Read.
func Merge(current []Tag, h8 string, delivered Set, o MergeOptions) ([]Tag, Progress, error) {
	p := Read(current, h8, delivered.Len())
	if p.Conflict {
		return nil, p, ErrConflict
	}
	mark := o.Complete && !p.BlocksDeletion()
	value := encode(h8, delivered.union(p.Delivered))
	out := make([]Tag, 0, len(current)+2)
	for _, t := range current {
		if t.Key == KeyProgress || (mark && t.Key == KeyState) {
			continue
		}
		out = append(out, t)
	}
	out = append(out, Tag{Key: KeyProgress, Value: value})
	if mark {
		out = append(out, Tag{Key: KeyState, Value: StateDelivered})
	}
	if len(out) > MaxTags {
		return nil, p, ErrCapacity
	}
	return out, p, nil
}

// CheckCapacity reports, before any delivery, whether every Merge of this message will have room (design §3.4,
// §3.2 step 5): nil, or ErrCapacity. retain is the completion policy; under it a slot is reserved for
// KeyState, which one existing KeyState reuses (Merge keeps a KeyState it can't read). KeyHold isn't reserved,
// because it's only written on a conflict.
func CheckCapacity(current []Tag, retain bool) error {
	n := 1
	reserved := false // under retain, the KeyState slot; an existing KeyState reuses it
	if retain {
		n++
		reserved = true
	}
	for _, t := range current {
		switch {
		case t.Key == KeyProgress:
		case reserved && t.Key == KeyState:
			reserved = false
		default:
			n++
		}
	}
	if n > MaxTags {
		return ErrCapacity
	}
	return nil
}

// AddHold returns the tag set to write on a config_conflict (design §3.4): current with KeyHold set and a
// KeyState of StateDelivered removed, so a lifecycle rule filtered on the state tag can't expire the held
// object. Every other tag, an unreadable KeyState included, is kept as it is. If nothing changes, current is
// returned as it is. It fails with ErrCapacity (hold_failed) if there's no room.
func AddHold(current []Tag) ([]Tag, error) {
	out := make([]Tag, 0, len(current)+1)
	held := false
	for _, t := range current {
		if t.Key == KeyState && t.Value == StateDelivered {
			continue
		}
		held = held || t.Key == KeyHold
		out = append(out, t)
	}
	if held {
		if len(out) == len(current) {
			return current, nil
		}
		return out, nil
	}
	if len(out) >= MaxTags {
		return nil, ErrCapacity
	}
	return append(out, Tag{Key: KeyHold, Value: holdValue}), nil
}
