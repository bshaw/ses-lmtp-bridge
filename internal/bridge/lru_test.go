// SPDX-License-Identifier: MIT

package bridge

import (
	"testing"

	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
)

func TestMemoryEviction(t *testing.T) {
	t.Parallel()
	var got []lost
	m := newMemory(2, func(l lost) { got = append(got, l) })
	ref := func(k string) objstore.Ref { return objstore.Ref{Bucket: "b", Key: k} }
	m.update(ref("a"), func(e *entry) { e.completed, e.h8 = true, "01234567" })
	m.update(ref("b"), func(e *entry) { e.dlqSent = "id" })
	if _, ok := m.get(ref("a")); !ok { // a is now the most recent
		t.Fatal("a missing")
	}
	m.update(ref("c"), func(e *entry) { e.exactSize = 5 })
	if _, ok := m.get(ref("b")); ok {
		t.Error("b not evicted")
	}
	m.update(ref("a"), func(e *entry) { e.exactSize = 1 })
	m.update(ref("d"), func(*entry) {})
	want := []lost{{dlqSent: true}, {exactSize: true}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("evicted %+v, want %+v", got, want)
	}
}

func TestEvictionMetrics(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.Metrics.evicted(lost{completed: true, dlqSent: true, exactSize: true})
	for _, l := range []string{"completed", "dlq_sent", "exact_size"} {
		e.wantMetric(`seslmtp_lru_evictions_total{lost="`+l+`"}`, "1")
	}
}

// TestEvictionWired checks that the bridge's own memory holds LRU_SIZE entries and counts what it loses.
func TestEvictionWired(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(e *env) { e.cfg.LRUSize = 1 })
	e.handle(note{}.body(t))
	e.wantMetric(`seslmtp_lru_evictions_total{lost="completed"}`, "0")
	e.b.memory.update(objstore.Ref{Bucket: testBucket, Key: "other"}, func(*entry) {})
	e.wantMetric(`seslmtp_lru_evictions_total{lost="completed"}`, "1")
}
