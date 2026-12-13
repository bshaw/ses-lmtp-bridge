// SPDX-License-Identifier: MIT

package progress

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// FuzzRoundTrip: any delivered set survives encode and Read, and Merge never clears a bit.
func FuzzRoundTrip(f *testing.F) {
	f.Add(uint16(1), []byte{0x80}, []byte{})
	f.Add(uint16(10), []byte{0x80, 0x40}, []byte{0x01, 0xff})
	f.Add(uint16(MaxIndices), []byte{0xff, 0x00, 0xaa}, []byte{0x55})
	f.Fuzz(func(t *testing.T, n16 uint16, a, b []byte) {
		n := int(n16)%MaxIndices + 1
		sa, sb := fromBytes(n, a), fromBytes(n, b)
		tags := checkFirstWrite(t, n, sa)
		tags, _, err := Merge(tags, h8, sb, MergeOptions{Complete: true})
		if err != nil {
			t.Fatal(err)
		}
		p := read(t, tags, n)
		for i := range n {
			if p.Delivered.Has(i) != (sa.Has(i) || sb.Has(i)) {
				t.Fatalf("index %d: got %v, want the union", i, p.Delivered.Has(i))
			}
		}
		if !p.Retained || p.Unreadable {
			t.Fatalf("retain: %+v", p)
		}
	})
}

// checkFirstWrite merges s into an untagged object, checks the value against naiveEncode and that Read gets s
// back, and returns the tags.
func checkFirstWrite(t *testing.T, n int, s Set) []Tag {
	t.Helper()
	tags, _, err := Merge(nil, h8, s, MergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 1 || len(tags[0].Value) > maxValueLen {
		t.Fatalf("Merge = %d tags, value length %d", len(tags), len(tags[0].Value))
	}
	if want := naiveEncode(n, s); tags[0].Value != want {
		t.Fatalf("Merge wrote %q, the reference encoding is %q", tags[0].Value, want)
	}
	p := read(t, tags, n)
	if p.Unreadable || p.Conflict || !slices.Equal(members(p.Delivered), members(s)) {
		t.Fatalf("round trip lost bits: %+v", p)
	}
	return tags
}

// naiveEncode is an independent reference for the tag value, written straight from design §3.4: ceil(n/8)
// bytes, so 8*ceil(n/8) bit positions; base32 character c covers positions 5c to 5c+4, most significant first,
// a position is 1 only if it's an index in s, and the RFC 4648 alphabet maps the five bits to a character.
func naiveEncode(n int, s Set) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	bits := (n + 7) / 8 * 8
	var out strings.Builder
	out.WriteString(h8 + ".")
	for c := 0; c*5 < bits; c++ {
		v := 0
		for k := range 5 {
			v <<= 1
			if s.Has(c*5 + k) {
				v |= 1
			}
		}
		out.WriteByte(alphabet[v])
	}
	return out.String()
}

// fromBytes reads bits of b, MSB first, as indices below n.
func fromBytes(n int, b []byte) Set {
	s, err := NewSet(n)
	if err != nil {
		panic(err)
	}
	for i := range min(n, len(b)*8) {
		if b[i/8]&(0x80>>(i%8)) != 0 {
			s.Add(i)
		}
	}
	return s
}

// FuzzRead: arbitrary tag values never panic, a value that Read accepts re-encodes to itself, and Merge keeps
// every bit Read reported.
func FuzzRead(f *testing.F) {
	for _, v := range []string{"", h8 + ".QA", h8 + ".QBAA", other + ".AA", h8 + ".QB", h8 + ".Q\nA", h8 + "."} {
		f.Add(v, uint16(10), false)
	}
	f.Fuzz(func(t *testing.T, v string, n16 uint16, dup bool) {
		n := int(n16)%MaxIndices + 1
		tags := []Tag{{Key: KeyProgress, Value: v}}
		if dup {
			tags = append(tags, Tag{Key: KeyProgress, Value: h8 + ".AA"})
		}
		p := read(t, tags, n)
		if !p.Unreadable && !p.Conflict && !dup && v != encode(h8, p.Delivered) {
			t.Fatalf("accepted a non-canonical value")
		}
		checkMergeKeeps(t, tags, p)
	})
}

// checkMergeKeeps asserts that Merge over tags refuses a conflict, writes a readable tag and keeps every index p
// says is delivered.
func checkMergeKeeps(t *testing.T, tags []Tag, p Progress) {
	t.Helper()
	n := p.Delivered.Len()
	out, _, err := Merge(tags, h8, set(t, n), MergeOptions{})
	if p.Conflict {
		if err == nil {
			t.Fatal("Merge overwrote a conflicting tag")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	q := read(t, out, n)
	if q.Unreadable || q.Conflict {
		t.Fatalf("Merge wrote an unreadable tag: %+v", q)
	}
	for _, i := range members(p.Delivered) {
		if !q.Delivered.Has(i) {
			t.Fatalf("Merge cleared index %d", i)
		}
	}
}

// FuzzMergeTagSet builds tag sets from a small key alphabet and checks Merge against CheckCapacity and
// against what it must keep: one progress tag, every other tag in order (KeyState moves only when Merge marks
// the object delivered), and no KeyState added to an object whose tags block deletion.
func FuzzMergeTagSet(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6}, false)
	f.Add([]byte{2, 2, 3, 3, 0, 0, 0, 0, 0, 0}, true)
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 1}, true)
	f.Fuzz(func(t *testing.T, keys []byte, complete bool) {
		current := tagSet(keys)
		p := read(t, current, 1)
		out, _, err := Merge(current, h8, set(t, 1), MergeOptions{Complete: complete})
		capErr := CheckCapacity(current, complete)
		if err != nil {
			if !errors.Is(err, ErrCapacity) || capErr == nil {
				t.Fatalf("Merge = %v, CheckCapacity = %v", err, capErr)
			}
			return
		}
		checkKept(t, current, out, complete && !p.BlocksDeletion())
	})
}

// tagSet maps each byte to a tag from a small alphabet; foreign keys are made distinct by position.
func tagSet(keys []byte) []Tag {
	alphabet := []Tag{
		{Key: "foreign", Value: "x"},
		{Key: KeyHold, Value: "1"},
		{Key: KeyState, Value: StateDelivered},
		{Key: KeyState, Value: "other"},
		{Key: KeyProgress, Value: h8 + ".QA"},
		{Key: KeyProgress, Value: "junk"},
		{Key: "seslmtp-v2", Value: "x"},
	}
	current := make([]Tag, 0, len(keys))
	for i, k := range keys {
		tag := alphabet[int(k)%len(alphabet)]
		if tag.Key == "foreign" {
			tag.Key += string(rune('a' + i%26))
		}
		current = append(current, tag)
	}
	return current
}

// checkKept asserts that out holds exactly one progress tag, every tag of current other than the progress
// tag (and KeyState when mark) in order, and one KeyState=StateDelivered at the end when mark.
func checkKept(t *testing.T, current, out []Tag, mark bool) {
	t.Helper()
	var want []Tag
	for _, tag := range current {
		if tag.Key != KeyProgress && (!mark || tag.Key != KeyState) {
			want = append(want, tag)
		}
	}
	tail := []Tag{{Key: KeyProgress}}
	if mark {
		tail = append(tail, Tag{Key: KeyState, Value: StateDelivered})
	}
	if len(out) != len(want)+len(tail) || !slices.Equal(out[:len(want)], want) {
		t.Fatalf("Merge(%s) = %s", dump(current), dump(out))
	}
	for i, tag := range out[len(want):] {
		if tag.Key != tail[i].Key || (tail[i].Value != "" && tag.Value != tail[i].Value) {
			t.Fatalf("Merge(%s) = %s", dump(current), dump(out))
		}
	}
}
