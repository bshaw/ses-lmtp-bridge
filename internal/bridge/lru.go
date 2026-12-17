// SPDX-License-Identifier: MIT

package bridge

import (
	"container/list"
	"sync"

	"github.com/bshaw/ses-lmtp-bridge/internal/objstore"
)

// entry is what the bridge remembers about one object for the process lifetime (design §3.4).
type entry struct {
	// h8 is the recipient digest of the notification that last set completed. Never logged.
	h8 string
	// completed is set once the object's message completed (every index delivered or dropped by policy).
	completed bool
	// dlqSent is the source SQS MessageId whose remainder was sent to the DLQ.
	dlqSent string
	// exactSize is the body size measured after an under-declared SIZE; 0 when unknown.
	exactSize int64
}

// lost says which facts an evicted entry held, for the eviction metric.
type lost struct{ completed, dlqSent, exactSize bool }

// memory is the per-object LRU (design §3.4). It's safe for concurrent use.
type memory struct {
	mu      sync.Mutex
	max     int
	order   *list.List // of objstore.Ref, most recent first
	entries map[objstore.Ref]*memItem
	evicted func(lost)
}

type memItem struct {
	e   entry
	pos *list.Element
}

func newMemory(maxEntries int, evicted func(lost)) *memory {
	return &memory{max: maxEntries, order: list.New(), entries: map[objstore.Ref]*memItem{}, evicted: evicted}
}

// get returns the entry for r, if any, and marks it recently used.
func (m *memory) get(r objstore.Ref) (entry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.entries[r]
	if !ok {
		return entry{}, false
	}
	m.order.MoveToFront(it.pos)
	return it.e, true
}

// update applies f to the entry for r, creating it if needed, and evicts the least recently used entry
// when the memory is over its size.
func (m *memory) update(r objstore.Ref, f func(*entry)) {
	m.mu.Lock()
	it, ok := m.entries[r]
	if ok {
		m.order.MoveToFront(it.pos)
	} else {
		it = &memItem{pos: m.order.PushFront(r)}
		m.entries[r] = it
	}
	f(&it.e)
	var gone []lost
	for m.order.Len() > m.max {
		last := m.order.Back()
		ref, _ := m.order.Remove(last).(objstore.Ref)
		e := m.entries[ref].e
		delete(m.entries, ref)
		gone = append(gone, lost{completed: e.completed, dlqSent: e.dlqSent != "", exactSize: e.exactSize > 0})
	}
	m.mu.Unlock()
	for _, l := range gone {
		m.evicted(l)
	}
}

// locks serialises work on one object (design §3.1): SNS duplicates, and any two notifications for the
// same object, are handled one after the other.
type locks struct {
	mu   sync.Mutex
	held map[objstore.Ref]*objLock
}

type objLock struct {
	mu      sync.Mutex
	waiters int // holders and waiters; the entry goes when it drops to 0
}

func newLocks() *locks { return &locks{held: map[objstore.Ref]*objLock{}} }

// lock locks r and returns its unlock function.
func (l *locks) lock(r objstore.Ref) func() {
	l.mu.Lock()
	ol, ok := l.held[r]
	if !ok {
		ol = &objLock{}
		l.held[r] = ol
	}
	ol.waiters++
	l.mu.Unlock()
	ol.mu.Lock()
	return func() {
		ol.mu.Unlock()
		l.mu.Lock()
		ol.waiters--
		if ol.waiters == 0 {
			delete(l.held, r)
		}
		l.mu.Unlock()
	}
}
