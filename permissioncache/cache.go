package permissioncache

import (
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	pcache "github.com/casbin/casbin/v3/persist/cache"
)

type entry struct {
	value     bool
	ttl       time.Duration
	expiresAt time.Time
	lastUsed  int64
	tags      []string
}

func (e *entry) expired(now time.Time) bool {
	return e.ttl > 0 && !e.expiresAt.IsZero() && now.After(e.expiresAt)
}

// Cache is a bounded decision cache with tag-aware invalidation and an
// invalidation barrier. It is safe for concurrent use.
type Cache struct {
	// barrier is accessed atomically and must remain the first field on 32-bit
	// platforms where uint64 atomic access requires alignment.
	barrier uint64

	maxEntries     int
	now            func() time.Time
	logger         Logger
	validator      NoticeValidator
	metrics        *Metrics
	rejectionLimit int

	mu       sync.Mutex
	items    sync.Map
	size     int
	tagIndex map[string]map[string]struct{}

	seenNoticeIDs        map[string]uint64
	noticeOrder          []string
	noticeHistory        int
	lastExternalRevision uint64

	rejectionMu sync.Mutex
	rejections  []RejectionRecord
}

var _ pcache.Cache = (*Cache)(nil)

// NewCache creates a cache that holds at most maxEntries decision entries.
// A non-positive maxEntries uses DefaultMaxEntries.
func NewCache(maxEntries int, options ...Option) *Cache {
	config := defaultConfig(maxEntries)
	for _, option := range options {
		option(&config)
	}
	if config.MaxEntries <= 0 {
		config.MaxEntries = DefaultMaxEntries
	}
	if config.NoticeHistory <= 0 {
		config.NoticeHistory = DefaultNoticeHistory
	}
	if config.RejectionLimit <= 0 {
		config.RejectionLimit = DefaultRejectionBuffer
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Logger == nil {
		config.Logger = noopLogger{}
	}
	if config.Metrics == nil {
		config.Metrics = &Metrics{}
	}

	return &Cache{
		maxEntries:     config.MaxEntries,
		now:            config.Now,
		logger:         config.Logger,
		validator:      config.Validator,
		metrics:        config.Metrics,
		rejectionLimit: config.RejectionLimit,
		tagIndex:       make(map[string]map[string]struct{}),
		seenNoticeIDs:  make(map[string]uint64),
		noticeHistory:  config.NoticeHistory,
	}
}

// Get returns a cached decision. It returns ErrNoSuchKey for missing or expired
// entries. The read path is lock-free and avoids clock/metrics work for entries
// without a TTL.
func (c *Cache) Get(key string) (bool, error) {
	value, ok := c.items.Load(key)
	if !ok {
		return false, ErrNoSuchKey
	}
	cached := value.(*entry)
	if cached.ttl > 0 {
		now := c.now()
		if cached.expired(now) {
			return false, ErrNoSuchKey
		}
	}
	return cached.value, nil
}

// Set stores a decision using the cache.Cache contract. The optional first
// argument is a time.Duration TTL; zero or negative means no expiration.
func (c *Cache) Set(key string, value bool, extra ...interface{}) error {
	ttl, err := c.ttlFromExtra(extra)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.putLocked(key, value, nil, ttl)
	return nil
}

// SetWithTags stores a decision and indexes it under canonical invalidation tags.
func (c *Cache) SetWithTags(key string, value bool, tags []string, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.putLocked(key, value, tags, ttl)
	return nil
}

// BeginBarrier returns the current invalidation barrier. Call it before running
// an authoritative decision and pass the value to StoreChecked.
func (c *Cache) BeginBarrier() uint64 {
	return atomic.LoadUint64(&c.barrier)
}

// StoreChecked stores a decision only if no invalidation barrier advanced while
// the authoritative decision was being computed.
func (c *Cache) StoreChecked(key string, value bool, tags []string, ttl time.Duration, barrier uint64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if atomic.LoadUint64(&c.barrier) != barrier {
		atomic.AddUint64(&c.metrics.StaleStoresRejected, 1)
		return false, ErrStaleStore
	}
	c.putLocked(key, value, tags, ttl)
	return true, nil
}

// Delete removes one key and its tag index membership.
func (c *Cache) Delete(key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.deleteKeyLocked(key) {
		return ErrNoSuchKey
	}
	return nil
}

// Clear removes every decision and advances the invalidation barrier.
func (c *Cache) Clear() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := c.clearLocked()
	atomic.AddUint64(&c.barrier, 1)
	atomic.AddUint64(&c.metrics.Invalidations, 1)
	atomic.AddUint64(&c.metrics.RemovedEntries, uint64(removed))
	return nil
}

// Len returns the number of entries currently counted by the cache. Expired
// entries remain counted until eviction or deletion.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.size
}

// MaxEntries returns the configured hard cap.
func (c *Cache) MaxEntries() int {
	return c.maxEntries
}

// Stats returns a point-in-time copy of size and metrics.
func (c *Cache) Stats() Stats {
	c.mu.Lock()
	entries := c.size
	c.mu.Unlock()
	return c.metrics.snapshot(entries, c.maxEntries)
}

func (c *Cache) ttlFromExtra(extra []interface{}) (time.Duration, error) {
	if len(extra) == 0 {
		return 0, nil
	}
	switch ttl := extra[0].(type) {
	case time.Duration:
		return ttl, nil
	case time.Time:
		if ttl.IsZero() {
			return 0, nil
		}
		return c.now().Sub(ttl) * -1, nil
	default:
		return 0, fmt.Errorf("permissioncache: unsupported TTL type %T", extra[0])
	}
}

func (c *Cache) putLocked(key string, value bool, tags []string, ttl time.Duration) {
	now := c.now()
	_, existed := c.items.Load(key)
	if existed {
		if previous, ok := c.items.Load(key); ok {
			old := previous.(*entry)
			c.removeTagsLocked(key, old.tags)
		}
	} else if c.size >= c.maxEntries {
		c.evictOneLocked(now)
	}

	normalizedTags := normalizeTags(tags)
	cached := &entry{
		value:    value,
		ttl:      ttl,
		lastUsed: now.UnixNano(),
		tags:     normalizedTags,
	}
	if ttl > 0 {
		cached.expiresAt = now.Add(ttl)
	}
	c.items.Store(key, cached)
	if !existed {
		c.size++
	}
	for _, tag := range normalizedTags {
		c.addTagLocked(tag, key)
	}
	atomic.AddUint64(&c.metrics.Stores, 1)
}

func (c *Cache) evictOneLocked(now time.Time) {
	var expiredKey string
	var oldestKey string
	oldestUsed := int64(math.MaxInt64)

	c.items.Range(func(key, value interface{}) bool {
		cached := value.(*entry)
		if cached.expired(now) {
			expiredKey = key.(string)
			return false
		}
		lastUsed := atomic.LoadInt64(&cached.lastUsed)
		if lastUsed < oldestUsed {
			oldestUsed = lastUsed
			oldestKey = key.(string)
		}
		return true
	})

	evictedKey := expiredKey
	if evictedKey == "" {
		evictedKey = oldestKey
	}
	if evictedKey != "" && c.deleteKeyLocked(evictedKey) {
		atomic.AddUint64(&c.metrics.Evictions, 1)
	}
}

func (c *Cache) deleteKeyLocked(key string) bool {
	value, ok := c.items.LoadAndDelete(key)
	if !ok {
		return false
	}
	cached := value.(*entry)
	c.removeTagsLocked(key, cached.tags)
	c.size--
	return true
}

func (c *Cache) clearLocked() int {
	removed := c.size
	c.items.Range(func(key, _ interface{}) bool {
		c.items.Delete(key)
		return true
	})
	c.tagIndex = make(map[string]map[string]struct{})
	c.size = 0
	return removed
}

func (c *Cache) addTagLocked(tag, key string) {
	members, ok := c.tagIndex[tag]
	if !ok {
		members = make(map[string]struct{})
		c.tagIndex[tag] = members
	}
	members[key] = struct{}{}
}

func (c *Cache) removeTagsLocked(key string, tags []string) {
	for _, tag := range tags {
		members, ok := c.tagIndex[tag]
		if !ok {
			continue
		}
		delete(members, key)
		if len(members) == 0 {
			delete(c.tagIndex, tag)
		}
	}
}

func (c *Cache) keysForTagsLocked(tags []string) []string {
	seen := make(map[string]struct{})
	keys := make([]string, 0)
	for _, tag := range normalizeTags(tags) {
		for key := range c.tagIndex[tag] {
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			keys = append(keys, key)
		}
	}
	return keys
}

func normalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tags))
	normalized := make([]string, 0, len(tags))
	for _, tag := range tags {
		if tag == "" {
			continue
		}
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		normalized = append(normalized, tag)
	}
	if len(normalized) == 0 {
		return nil
	}
	return normalized
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}
