// SPDX-License-Identifier: MIT

package progress

import (
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/address"
	"github.com/bshaw/ses-lmtp-bridge/internal/sesnotify"
)

const (
	h8    = "0123abcd"
	other = "fedc9876"
)

func set(t *testing.T, n int, idx ...int) Set {
	t.Helper()
	s, err := NewSet(n)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range idx {
		s.Add(i)
	}
	return s
}

func members(s Set) []int {
	var out []int
	for i := range s.Len() {
		if s.Has(i) {
			out = append(out, i)
		}
	}
	return out
}

func read(t *testing.T, tags []Tag, n int) Progress {
	t.Helper()
	return Read(tags, h8, n)
}

func TestMaxIndices(t *testing.T) {
	t.Parallel()
	const design = 1232 // design §3.4
	if got := []int{MaxIndices, sesnotify.MaxRecipients}; !slices.Equal(got, []int{design, design}) {
		t.Fatalf("MaxIndices, sesnotify.MaxRecipients = %v, want %d", got, design)
	}
	all := set(t, MaxIndices)
	for i := range MaxIndices {
		all.Add(i)
	}
	if v := encode(h8, all); len(v) != maxValueLen {
		t.Fatalf("a full tag is %d characters, want exactly the S3 limit %d", len(v), maxValueLen)
	}
}

func TestNewSet(t *testing.T) {
	t.Parallel()
	for _, n := range []int{-1, 0, MaxIndices + 1} {
		if _, err := NewSet(n); !errors.Is(err, ErrSize) {
			t.Errorf("NewSet(%d) error = %v, want ErrSize", n, err)
		}
	}
	for _, n := range []int{1, 8, 9, MaxIndices} {
		s, err := NewSet(n)
		if err != nil || s.Len() != n || s.Count() != 0 {
			t.Errorf("NewSet(%d) = len %d count %d, %v", n, s.Len(), s.Count(), err)
		}
	}
}

func TestSet(t *testing.T) {
	t.Parallel()
	s := set(t, 10, 0, 9, 3, 3)
	if got := members(s); !slices.Equal(got, []int{0, 3, 9}) || s.Count() != 3 {
		t.Fatalf("members = %v, count %d", got, s.Count())
	}
	for _, i := range []int{-1, 10, 1 << 20} {
		if s.Has(i) {
			t.Errorf("Has(%d) = true for an index out of range", i)
		}
	}
	c := s.Clone()
	c.Add(1)
	if s.Has(1) || !c.Has(1) {
		t.Fatal("Clone shares storage")
	}
	var zero Set
	if zero.Len() != 0 || zero.Has(0) || zero.Count() != 0 {
		t.Fatal("zero Set isn't empty")
	}
}

func TestSetAddOutOfRange(t *testing.T) {
	t.Parallel()
	for _, i := range []int{-1, -8, 10, 15, 16} {
		func() {
			defer func() {
				// The guard's own panic, not a runtime error from a negative shift or an index past the slice.
				if r := recover(); r != "progress: index out of range" {
					t.Errorf("Add(%d) panic = %v, want the range guard", i, r)
				}
			}()
			set(t, 10).Add(i)
		}()
	}
}

// The bit order is part of the stored format: index 0 is the high bit of the first byte.
func TestEncodeGolden(t *testing.T) {
	t.Parallel()
	tests := []struct {
		n    int
		idx  []int
		want string
	}{
		{n: 1, want: h8 + ".AA"},
		{n: 1, idx: []int{0}, want: h8 + ".QA"},
		{n: 10, idx: []int{0, 9}, want: h8 + ".QBAA"},
		{n: 5, idx: []int{0, 1, 2, 3, 4}, want: h8 + ".7A"},
		{n: 16, idx: []int{7, 8}, want: h8 + ".AGAA"},
	}
	for _, tt := range tests {
		if got := encode(h8, set(t, tt.n, tt.idx...)); got != tt.want {
			t.Errorf("encode(n=%d, %v) = %q, want %q", tt.n, tt.idx, got, tt.want)
		}
	}
}

// panicValue returns what f panics with, or nil.
func panicValue(f func()) (v any) {
	defer func() { v = recover() }()
	f()
	return nil
}

// Bad arguments panic with the bare sentinel, which carries no input, from Read and from Merge.
func TestReadArguments(t *testing.T) {
	t.Parallel()
	secret := []Tag{{Key: "alice@example.com", Value: "alice@example.com"}}
	check := func(name string, f func(), want error) {
		t.Helper()
		// Same identity and same text, as in TestErrorsAreSentinels.
		v := panicValue(f)
		if err, ok := v.(error); !ok || !errors.Is(err, want) || err.Error() != want.Error() {
			t.Errorf("%s panicked with %v, want the bare sentinel %v", name, v, want)
		}
	}
	for _, d := range []string{"", "0123abc", "0123abcde", "0123ABCD", "0123abcg", "0123abc.", "0123abc:", "0123abc/", "0123abc`", "alice@example.com"} {
		check(fmt.Sprintf("Read(digest %q)", d), func() { Read(secret, d, 1) }, ErrDigest)
	}
	check("Read(n=0)", func() { Read(secret, h8, 0) }, ErrSize)
	check("Read(n=MaxIndices+1)", func() { Read(secret, h8, MaxIndices+1) }, ErrSize)
	check("Merge(bad digest)", func() { _, _, _ = Merge(secret, "alice@example.com", set(t, 1), MergeOptions{}) }, ErrDigest)
	check("Merge(zero Set)", func() { _, _, _ = Merge(secret, h8, Set{}, MergeOptions{}) }, ErrSize)
}

func TestRead(t *testing.T) {
	t.Parallel()
	v := func(digest, enc string) Tag { return Tag{Key: KeyProgress, Value: digest + "." + enc} }
	foreign := Tag{Key: "owner", Value: "x"}
	tests := []struct {
		name      string
		tags      []Tag
		n         int
		delivered []int
		conflict  bool
		unread    bool
		held      bool
		retained  bool
	}{
		{name: "no tags", n: 3},
		{name: "foreign only", tags: []Tag{foreign, {Key: "seslmtp", Value: "1"}, {Key: "SESLMTP-V1", Value: "?"}}, n: 3},
		{name: "readable", tags: []Tag{foreign, v(h8, "QBAA")}, n: 10, delivered: []int{0, 9}},
		{name: "readable, nothing delivered", tags: []Tag{v(h8, "AA")}, n: 1},
		{name: "conflict", tags: []Tag{v(other, "QBAA")}, n: 10, conflict: true},
		{name: "conflict, other length", tags: []Tag{v(other, "QA")}, n: 10, conflict: true},
		{name: "conflict, malformed bitmap", tags: []Tag{v(other, "QB")}, n: 1, conflict: true},
		{name: "conflict, garbage bitmap", tags: []Tag{v(other, "?")}, n: 1, conflict: true},
		{name: "conflict next to our tag", tags: []Tag{v(h8, "QA"), v(other, "QA")}, n: 1, delivered: []int{0}, conflict: true, unread: true},
		{name: "hold", tags: []Tag{{Key: KeyHold, Value: "1"}}, n: 1, held: true},
		{name: "hold, any value", tags: []Tag{{Key: KeyHold}}, n: 1, held: true},
		{name: "retained", tags: []Tag{v(h8, "QA"), {Key: KeyState, Value: StateDelivered}}, n: 1, delivered: []int{0}, retained: true},
		{name: "unknown state", tags: []Tag{{Key: KeyState, Value: "Delivered"}}, n: 1, unread: true},
		{name: "empty state", tags: []Tag{{Key: KeyState}}, n: 1, unread: true},
		{name: "unknown version", tags: []Tag{{Key: "seslmtp-v2", Value: "x"}}, n: 1, unread: true},
		{
			name: "unknown version keeps v1 bits", tags: []Tag{{Key: "seslmtp-v2", Value: "x"}, v(h8, "QBAA")},
			n: 10, delivered: []int{0, 9}, unread: true,
		},
		{name: "version prefix only", tags: []Tag{{Key: "seslmtp-v", Value: "x"}}, n: 1, unread: true},
		{name: "empty value", tags: []Tag{{Key: KeyProgress}}, n: 1, unread: true},
		{name: "no dot", tags: []Tag{{Key: KeyProgress, Value: h8 + "QA"}}, n: 1, unread: true},
		{name: "upper-case digest", tags: []Tag{v("0123ABCD", "QA")}, n: 1, unread: true},
		{name: "short digest", tags: []Tag{v("0123abc", "QA")}, n: 1, unread: true},
		{name: "empty bitmap", tags: []Tag{v(h8, "")}, n: 1, unread: true},
		{name: "padded", tags: []Tag{v(h8, "QA======")}, n: 1, unread: true},
		{name: "lower-case base32", tags: []Tag{v(h8, "qa")}, n: 1, unread: true},
		{name: "non-canonical trailing bits", tags: []Tag{v(h8, "QB")}, n: 1, unread: true},
		{name: "embedded newline", tags: []Tag{v(h8, "Q\nA")}, n: 1, unread: true},
		{name: "bad base32", tags: []Tag{v(h8, "Q1")}, n: 1, unread: true},
		{name: "second dot", tags: []Tag{v(h8, "QA.QA")}, n: 1, unread: true},
		{name: "bitmap too long", tags: []Tag{v(h8, "QBAA")}, n: 8, conflict: true},
		{name: "bitmap too short", tags: []Tag{v(h8, "QA")}, n: 9, conflict: true},
		{name: "bit past n", tags: []Tag{v(h8, "QBAA")}, n: 9, conflict: true},
		{name: "bit at n-1", tags: []Tag{v(h8, "AAAA")}, n: 9},
		{name: "whole bytes", tags: []Tag{v(h8, "AGAA")}, n: 16, delivered: []int{7, 8}},
		{
			name: "duplicate progress keys union", tags: []Tag{v(h8, "QAAA"), v(h8, "ABAA")}, n: 10,
			delivered: []int{0, 9}, unread: true,
		},
		{
			name: "duplicate, malformed first", tags: []Tag{v(h8, "?"), v(h8, "ABAA")}, n: 10,
			delivered: []int{9}, unread: true,
		},
		{name: "duplicate hold", tags: []Tag{{Key: KeyHold}, {Key: KeyHold}}, n: 1, held: true, unread: true},
		{
			name: "duplicate state", tags: []Tag{{Key: KeyState, Value: StateDelivered}, {Key: KeyState, Value: StateDelivered}},
			n: 1, retained: true, unread: true,
		},
		{
			name: "duplicate unknown version keeps v1 bits",
			tags: []Tag{{Key: "seslmtp-v2", Value: "x"}, {Key: "seslmtp-v2", Value: "x"}, v(h8, "QBAA")},
			n:    10, delivered: []int{0, 9}, unread: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := read(t, tt.tags, tt.n)
			if got := members(p.Delivered); !slices.Equal(got, tt.delivered) {
				t.Errorf("delivered = %v, want %v", got, tt.delivered)
			}
			if p.Delivered.Len() != tt.n {
				t.Errorf("Delivered.Len() = %d, want %d", p.Delivered.Len(), tt.n)
			}
			if p.Conflict != tt.conflict || p.Unreadable != tt.unread || p.Held != tt.held || p.Retained != tt.retained {
				t.Errorf("conflict %v unreadable %v held %v retained %v, want %v %v %v %v", p.Conflict,
					p.Unreadable, p.Held, p.Retained, tt.conflict, tt.unread, tt.held, tt.retained)
			}
			if p.BlocksDeletion() != (tt.unread || tt.held || tt.conflict) {
				t.Errorf("BlocksDeletion() = %v", p.BlocksDeletion())
			}
		})
	}
}

func TestReadDoesNotModifyInput(t *testing.T) {
	t.Parallel()
	tags := []Tag{{Key: KeyProgress, Value: h8 + ".QA"}}
	p := read(t, tags, 1)
	p.Delivered.Add(0)
	if tags[0].Value != h8+".QA" {
		t.Fatal("input modified")
	}
}

func TestMerge(t *testing.T) {
	t.Parallel()
	foreign := []Tag{{Key: "a", Value: "1"}, {Key: "b", Value: "2"}}
	tests := []struct {
		name    string
		current []Tag
		idx     []int
		opts    MergeOptions
		want    []Tag
	}{
		{name: "fresh", idx: []int{0, 9}, want: []Tag{{Key: KeyProgress, Value: h8 + ".QBAA"}}},
		{
			name: "keeps foreign tags in order", current: foreign, idx: []int{0},
			want: append(slices.Clone(foreign), Tag{Key: KeyProgress, Value: h8 + ".QAAA"}),
		},
		{
			name: "unions with existing bits", current: []Tag{{Key: KeyProgress, Value: h8 + ".ABAA"}, foreign[0]},
			idx: []int{0}, want: []Tag{foreign[0], {Key: KeyProgress, Value: h8 + ".QBAA"}},
		},
		{
			name: "never clears a bit", current: []Tag{{Key: KeyProgress, Value: h8 + ".QBAA"}},
			want: []Tag{{Key: KeyProgress, Value: h8 + ".QBAA"}},
		},
		{
			name: "replaces a malformed tag", current: []Tag{{Key: KeyProgress, Value: "junk"}}, idx: []int{9},
			want: []Tag{{Key: KeyProgress, Value: h8 + ".ABAA"}},
		},
		{
			name: "collapses duplicate progress keys",
			current: []Tag{
				{Key: KeyProgress, Value: h8 + ".QAAA"}, {Key: KeyProgress, Value: h8 + ".ABAA"},
			},
			want: []Tag{{Key: KeyProgress, Value: h8 + ".QBAA"}},
		},
		{
			name: "keeps hold and unknown versions",
			current: []Tag{
				{Key: KeyHold, Value: "1"}, {Key: "seslmtp-v2", Value: "x"}, {Key: KeyState, Value: StateDelivered},
			},
			idx: []int{1},
			want: []Tag{
				{Key: KeyHold, Value: "1"},
				{Key: "seslmtp-v2", Value: "x"},
				{Key: KeyState, Value: StateDelivered},
				{Key: KeyProgress, Value: h8 + ".IAAA"},
			},
		},
		{
			name: "complete adds state", current: foreign, idx: []int{0}, opts: MergeOptions{Complete: true},
			want: append(slices.Clone(foreign), Tag{Key: KeyProgress, Value: h8 + ".QAAA"},
				Tag{Key: KeyState, Value: StateDelivered}),
		},
		{
			name: "complete moves an existing state", current: []Tag{{Key: KeyState, Value: StateDelivered}, foreign[0]},
			opts: MergeOptions{Complete: true},
			want: []Tag{foreign[0], {Key: KeyProgress, Value: h8 + ".AAAA"}, {Key: KeyState, Value: StateDelivered}},
		},
		{
			name: "complete keeps an unreadable state", current: []Tag{{Key: KeyState, Value: "other"}, foreign[0]},
			opts: MergeOptions{Complete: true},
			want: []Tag{{Key: KeyState, Value: "other"}, foreign[0], {Key: KeyProgress, Value: h8 + ".AAAA"}},
		},
		{
			name: "complete adds no state to a held object", current: []Tag{{Key: KeyHold, Value: "1"}},
			opts: MergeOptions{Complete: true},
			want: []Tag{{Key: KeyHold, Value: "1"}, {Key: KeyProgress, Value: h8 + ".AAAA"}},
		},
		{
			name: "complete adds no state next to an unknown version", current: []Tag{{Key: "seslmtp-v2", Value: "x"}},
			opts: MergeOptions{Complete: true},
			want: []Tag{{Key: "seslmtp-v2", Value: "x"}, {Key: KeyProgress, Value: h8 + ".AAAA"}},
		},
		{
			name: "an incomplete write adds no state", current: foreign, idx: []int{0},
			want: append(slices.Clone(foreign), Tag{Key: KeyProgress, Value: h8 + ".QAAA"}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := slices.Clone(tt.current)
			got, _, err := Merge(tt.current, h8, set(t, 10, tt.idx...), tt.opts)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Merge = %v\nwant    %v", dump(got), dump(tt.want))
			}
			if !slices.Equal(tt.current, before) {
				t.Error("input modified")
			}
			if err := CheckCapacity(tt.current, tt.opts.Complete); err != nil {
				t.Errorf("CheckCapacity = %v, but Merge fit", err)
			}
		})
	}
}

func TestMergeErrors(t *testing.T) {
	t.Parallel()
	if _, _, err := Merge([]Tag{{Key: KeyProgress, Value: other + ".AA"}}, h8, set(t, 1), MergeOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("conflict: error = %v, want ErrConflict", err)
	}
	// Bad arguments panic: TestReadArguments.
	// Another list's tag is never replaced, even when its bitmap is malformed or the wrong size for ours.
	for _, cur := range [][]Tag{
		{{Key: KeyProgress, Value: other + ".QB"}},
		{{Key: KeyProgress, Value: h8 + ".QBAA"}},
	} {
		if _, _, err := Merge(cur, h8, set(t, 1), MergeOptions{Complete: true}); !errors.Is(err, ErrConflict) {
			t.Errorf("Merge(%v) error = %v, want ErrConflict", dump(cur), err)
		}
	}
}

// dump prints tags for test messages; Tag itself prints redacted.
func dump(tags []Tag) string {
	parts := make([]string, len(tags))
	for i, t := range tags {
		parts[i] = t.Key + "=" + t.Value
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// A Tag never prints its key or value (design §5.2: h8 is never logged).
func TestTagRedacted(t *testing.T) {
	t.Parallel()
	tag := Tag{Key: "k-secret", Value: h8 + ".QA"}
	text, _ := tag.MarshalText()
	outs := []string{
		fmt.Sprint(tag), fmt.Sprintf("%v %+v %#v %s %q %x", tag, tag, tag, tag, tag, tag),
		fmt.Sprintf("%v %#v", []Tag{tag}, &tag), tag.String(), tag.GoString(), string(text), fmt.Sprint(tag.LogValue()),
	}
	for _, o := range outs {
		if strings.Contains(o, "secret") || strings.Contains(o, h8) {
			t.Errorf("Tag printed as %q", o)
		}
	}
	if tag.String() != "[tag]" {
		t.Errorf("String() = %q", tag.String())
	}
}

func foreignTags(n int) []Tag {
	tags := make([]Tag, n)
	for i := range tags {
		tags[i] = Tag{Key: "k" + strings.Repeat("x", i), Value: "v"}
	}
	return tags
}

// Edge case 42 (design §9): the capacity check before delivery agrees with what Merge can write.
func TestCapacity(t *testing.T) {
	t.Parallel()
	ours := Tag{Key: KeyProgress, Value: h8 + ".AA"}
	state := Tag{Key: KeyState, Value: StateDelivered}
	hold := Tag{Key: KeyHold, Value: "1"}
	tests := []struct {
		name    string
		current []Tag
		retain  bool
		fits    bool
		// mergeFits: the completing write fits although the check reserved a KeyState slot it won't use.
		mergeFits bool
	}{
		{name: "9 foreign", current: foreignTags(9), fits: true},
		{name: "10 foreign", current: foreignTags(10)},
		{name: "9 foreign and ours reuses its slot", current: append(foreignTags(9), ours), fits: true},
		{name: "retain, 8 foreign", current: foreignTags(8), retain: true, fits: true},
		{name: "retain, 9 foreign", current: foreignTags(9), retain: true},
		{
			name: "retain, 8 foreign, state and ours reuse slots", current: append(foreignTags(8), ours, state),
			retain: true, fits: true,
		},
		{name: "state counts without retain", current: append(foreignTags(8), state, ours), fits: true},
		{name: "state counts without retain, full", current: append(foreignTags(9), state)},
		{name: "existing hold counts", current: append(foreignTags(9), hold)},
		{name: "retain reserves state even when held", current: append(foreignTags(8), hold), retain: true, mergeFits: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := CheckCapacity(tt.current, tt.retain)
			_, _, merr := Merge(tt.current, h8, set(t, 1), MergeOptions{Complete: tt.retain})
			if tt.fits {
				if err != nil || merr != nil {
					t.Fatalf("CheckCapacity = %v, Merge = %v, want both nil", err, merr)
				}
				return
			}
			if !errors.Is(err, ErrCapacity) {
				t.Fatalf("CheckCapacity = %v, want ErrCapacity", err)
			}
			if tt.mergeFits != (merr == nil) || (merr != nil && !errors.Is(merr, ErrCapacity)) {
				t.Fatalf("Merge = %v, want fits %v", merr, tt.mergeFits)
			}
		})
	}
}

func TestAddHold(t *testing.T) {
	t.Parallel()
	cur := []Tag{{Key: "a", Value: "1"}, {Key: KeyProgress, Value: other + ".AA"}}
	got, err := AddHold(cur)
	want := append(slices.Clone(cur), Tag{Key: KeyHold, Value: "1"})
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("AddHold = %v, %v", got, err)
	}
	got[0].Value = "changed"
	if cur[0].Value != "1" {
		t.Fatal("AddHold result shares the input's storage")
	}

	held := []Tag{{Key: KeyHold, Value: "yes"}}
	if got, err := AddHold(held); err != nil || !slices.Equal(got, held) {
		t.Fatalf("already held: AddHold = %v, %v", got, err)
	}
	if got, err := AddHold(append(foreignTags(9), held...)); err != nil || len(got) != 10 {
		t.Fatalf("already held with 10 tags: AddHold = %v, %v", got, err)
	}
	if got, err := AddHold(foreignTags(9)); err != nil || len(got) != 10 || got[9] != (Tag{Key: KeyHold, Value: "1"}) {
		t.Fatalf("9 tags: AddHold = %v, %v, want the hold as the 10th tag", got, err)
	}
	if _, err := AddHold(foreignTags(10)); !errors.Is(err, ErrCapacity) {
		t.Fatalf("full: error = %v, want ErrCapacity", err)
	}
	if got, err := AddHold(nil); err != nil || !slices.Equal(got, []Tag{{Key: KeyHold, Value: "1"}}) {
		t.Fatalf("empty: AddHold = %v, %v", got, err)
	}
}

// The digest the bridge passes is address.Digest's; Read and Merge accept it.
func TestRealDigest(t *testing.T) {
	t.Parallel()
	d := address.Digest([]string{"alice@example.com", "bob@example.net"})
	s := set(t, 2, 1)
	tags, _, err := Merge(nil, d, s, MergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p := Read(tags, d, 2)
	if p.Conflict || p.Unreadable || !slices.Equal(members(p.Delivered), []int{1}) {
		t.Fatalf("round trip = %+v", p)
	}
}

// AddHold must not write into spare capacity of the caller's slice: a caller holding a longer view of the same
// array (or appending to it later) would see the hold appear, or lose it, behind its back.
func TestAddHoldSpareCapacity(t *testing.T) {
	t.Parallel()
	backing := make([]Tag, 3, 8)
	backing[0], backing[1], backing[2] = Tag{Key: "a", Value: "1"}, Tag{Key: "b", Value: "2"}, Tag{Key: "c", Value: "3"}
	cur := backing[:2]
	got, err := AddHold(cur)
	if err != nil || !slices.Equal(got, []Tag{{Key: "a", Value: "1"}, {Key: "b", Value: "2"}, {Key: KeyHold, Value: "1"}}) {
		t.Fatalf("AddHold = %v, %v", got, err)
	}
	if backing[2] != (Tag{Key: "c", Value: "3"}) {
		t.Fatalf("AddHold wrote %v into the caller's spare capacity", backing[2])
	}
}

// Design §3.4: a bitmap with this h8 that sets any bit at or beyond n is a conflict (it was written for another
// recipient count), and every bit below n is readable. The
// bitmaps are built with the standard library's base32 from raw bytes, independently of Set.
func TestReadEveryPaddingBit(t *testing.T) {
	t.Parallel()
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	for n := 1; n <= 24; n++ {
		nb := (n + 7) / 8
		for bit := range nb * 8 {
			b := make([]byte, nb)
			b[bit/8] = 0x80 >> (bit % 8)
			p := read(t, []Tag{{Key: KeyProgress, Value: h8 + "." + enc.EncodeToString(b)}}, n)
			if bit >= n {
				if !p.Conflict || p.Unreadable || p.Delivered.Count() != 0 {
					t.Errorf("n=%d, bit %d set: conflict %v, delivered %v; want conflict, none", n, bit,
						p.Conflict, members(p.Delivered))
				}
				continue
			}
			if p.Unreadable || p.Conflict || !slices.Equal(members(p.Delivered), []int{bit}) {
				t.Errorf("n=%d, bit %d set: unreadable %v, delivered %v; want [%d]", n, bit, p.Unreadable,
					members(p.Delivered), bit)
			}
		}
	}
}

// Errors never carry input: every failure path returns a bare sentinel, not a wrapped or formatted error.
func TestErrorsAreSentinels(t *testing.T) {
	t.Parallel()
	secret := "alice@example.com"
	conflict := []Tag{{Key: secret, Value: secret}, {Key: KeyProgress, Value: other + ".AA"}}
	full := append(foreignTags(9), Tag{Key: secret, Value: secret})
	merge := func(cur []Tag, d string, s Set) error { _, _, err := Merge(cur, d, s, MergeOptions{}); return err }
	tests := []struct {
		name string
		err  error
		want error
	}{
		{"Merge conflict", merge(conflict, h8, set(t, 1)), ErrConflict},
		{"Merge capacity", merge(full, h8, set(t, 1)), ErrCapacity},
		{"CheckCapacity", CheckCapacity(full, true), ErrCapacity},
		{"AddHold", func() error { _, err := AddHold(append(foreignTags(9), conflict[0])); return err }(), ErrCapacity},
	}
	for _, tt := range tests {
		// Same identity and same text: a wrapped or formatted error would add text, which could carry input.
		if tt.err == nil || !errors.Is(tt.err, tt.want) || tt.err.Error() != tt.want.Error() {
			t.Errorf("%s: error = %v, want the bare sentinel %v", tt.name, tt.err, tt.want)
		}
	}
	for _, e := range []error{ErrConflict, ErrCapacity, ErrDigest, ErrSize} {
		if strings.Contains(e.Error(), secret) || strings.Contains(e.Error(), h8) {
			t.Errorf("error %v carries input", e)
		}
	}
}

// A hold removes seslmtp-state=delivered, so a lifecycle rule filtered on it can't expire the held object
// (design §3.7), and keeps a state it can't read.
func TestAddHoldState(t *testing.T) {
	t.Parallel()
	state := Tag{Key: KeyState, Value: StateDelivered}
	odd := Tag{Key: KeyState, Value: "other"}
	hold := Tag{Key: KeyHold, Value: "1"}
	tests := []struct {
		name      string
		cur, want []Tag
	}{
		{name: "removes delivered", cur: []Tag{state, {Key: "a"}}, want: []Tag{{Key: "a"}, hold}},
		{name: "keeps unreadable", cur: []Tag{odd}, want: []Tag{odd, hold}},
		{name: "already held, removes delivered", cur: []Tag{hold, state}, want: []Tag{hold}},
		{name: "frees a slot", cur: append(foreignTags(9), state), want: append(foreignTags(9), hold)},
	}
	for _, tt := range tests {
		got, err := AddHold(tt.cur)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("%s: AddHold = %s, %v; want %s", tt.name, dump(got), err, dump(tt.want))
		}
	}
	if _, err := AddHold(append(foreignTags(9), odd)); !errors.Is(err, ErrCapacity) {
		t.Errorf("full with an unreadable state: error = %v, want ErrCapacity", err)
	}
}

// Merge reports the fresh read it merged against, on success and on every tag-related failure.
func TestMergeReturnsProgress(t *testing.T) {
	t.Parallel()
	for _, cur := range [][]Tag{
		{{Key: KeyProgress, Value: h8 + ".QA"}, {Key: KeyHold, Value: "1"}, {Key: "seslmtp-v2"}},
		{{Key: KeyProgress, Value: other + ".QA"}},
		append(foreignTags(10), Tag{Key: KeyState, Value: "other"}),
	} {
		_, got, _ := Merge(cur, h8, set(t, 1), MergeOptions{Complete: true})
		want := read(t, cur, 1)
		if got.Conflict != want.Conflict || got.Unreadable != want.Unreadable || got.Held != want.Held ||
			got.Retained != want.Retained || !slices.Equal(members(got.Delivered), members(want.Delivered)) {
			t.Errorf("Merge(%s) progress = %+v, want %+v", dump(cur), got, want)
		}
	}
}
