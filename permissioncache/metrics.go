package permissioncache

import "sync/atomic"

// Metrics contains monotonic counters for the cache and notification path.
// All fields are safe for concurrent atomic access.
type Metrics struct {
	Stores              uint64
	Evictions           uint64
	Invalidations       uint64
	RemovedEntries      uint64
	NoticesAccepted     uint64
	RejectedNotices     uint64
	OutOfOrderNotices   uint64
	DuplicateNotices    uint64
	StaleStoresRejected uint64
}

// Stats is an immutable snapshot of cache size and metrics.
type Stats struct {
	Entries             int
	MaxEntries          int
	Stores              uint64
	Evictions           uint64
	Invalidations       uint64
	RemovedEntries      uint64
	NoticesAccepted     uint64
	RejectedNotices     uint64
	OutOfOrderNotices   uint64
	DuplicateNotices    uint64
	StaleStoresRejected uint64
}

func (m *Metrics) snapshot(entries, maxEntries int) Stats {
	if m == nil {
		return Stats{Entries: entries, MaxEntries: maxEntries}
	}
	return Stats{
		Entries:             entries,
		MaxEntries:          maxEntries,
		Stores:              atomic.LoadUint64(&m.Stores),
		Evictions:           atomic.LoadUint64(&m.Evictions),
		Invalidations:       atomic.LoadUint64(&m.Invalidations),
		RemovedEntries:      atomic.LoadUint64(&m.RemovedEntries),
		NoticesAccepted:     atomic.LoadUint64(&m.NoticesAccepted),
		RejectedNotices:     atomic.LoadUint64(&m.RejectedNotices),
		OutOfOrderNotices:   atomic.LoadUint64(&m.OutOfOrderNotices),
		DuplicateNotices:    atomic.LoadUint64(&m.DuplicateNotices),
		StaleStoresRejected: atomic.LoadUint64(&m.StaleStoresRejected),
	}
}
