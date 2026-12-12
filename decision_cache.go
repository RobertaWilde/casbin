// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package casbin

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// ErrCacheUnhealthy reports that the decision cache can no longer be trusted and
// callers must fall back to a strong (uncached) policy evaluation.
var ErrCacheUnhealthy = errors.New("decision cache is unhealthy, falling back to strong enforcement")

// DefaultDecisionCacheSize bounds how many decisions a generation keeps before
// the oldest entries are evicted.
const DefaultDecisionCacheSize = 100000

type decisionEntry struct {
	value      bool
	generation uint64
	expiresAt  time.Time
	ttl        time.Duration
}

// decisionCache is a generation-tagged decision cache.
//
// Invalidation never mutates or scans existing entries: Invalidate only bumps an
// opaque generation counter, so an entry written by an older generation can never
// be served again. Reads take an atomic snapshot of the generation first, which
// makes the read/invalidate/write ordering linearizable without a global lock.
type decisionCache struct {
	items sync.Map // string -> decisionEntry

	// generation is read on every cache hit, so it stays first for 64-bit alignment.
	generation uint64

	mu         sync.Mutex
	size       int
	maxEntries int

	// unhealthy is set when an invalidation cannot be committed. While it stays
	// set, every lookup misses so callers re-evaluate against the live policy.
	unhealthy int32

	flightMu sync.Mutex
	flight   map[string]*inFlightCall
}

type inFlightCall struct {
	wg  sync.WaitGroup
	ok  bool
	err error
}

// newDecisionCache creates a cache holding at most maxEntries live entries per
// generation. A non-positive maxEntries disables the bound.
func newDecisionCache(maxEntries int) *decisionCache {
	return &decisionCache{
		maxEntries: maxEntries,
		flight:     make(map[string]*inFlightCall),
	}
}

// snapshotGeneration returns the generation that is current at call time.
func (c *decisionCache) snapshotGeneration() uint64 {
	return atomic.LoadUint64(&c.generation)
}

// healthy reports whether cached decisions may still be trusted.
func (c *decisionCache) healthy() bool {
	return atomic.LoadInt32(&c.unhealthy) == 0
}

// lookup returns a decision only when it belongs to the requested generation and
// has not expired. A stale or missing entry is reported with ok == false.
func (c *decisionCache) lookup(generation uint64, key string) (bool, bool) {
	if !c.healthy() {
		return false, false
	}
	value, ok := c.items.Load(key)
	if !ok {
		return false, false
	}
	entry := value.(decisionEntry)
	if entry.generation != generation {
		return false, false
	}
	if entry.ttl > 0 && time.Now().After(entry.expiresAt) {
		return false, false
	}
	return entry.value, true
}

// store records a decision for the given generation. Entries from older
// generations are never overwritten onto the live generation, so a slow writer
// can never resurrect a stale permission after Invalidate.
func (c *decisionCache) store(generation uint64, key string, value bool, ttl time.Duration) {
	if !c.healthy() || generation != c.snapshotGeneration() {
		return
	}

	entry := decisionEntry{
		value:      value,
		generation: generation,
		ttl:        ttl,
	}
	if ttl > 0 {
		entry.expiresAt = time.Now().Add(ttl)
	}

	c.mu.Lock()
	if _, exists := c.items.Load(key); !exists {
		if c.maxEntries > 0 && c.size >= c.maxEntries {
			c.evictLocked(c.maxEntries/2, c.snapshotGeneration())
		}
		c.size++
	}
	c.items.Store(key, entry)
	c.mu.Unlock()
}

// evictLocked drops up to n of the oldest entries. sync.Map does not keep
// insertion order, so eviction walks the map. Every entry left behind by an
// older generation is reclaimed first, which keeps repeated revocations from
// accumulating stale decisions; correctness only requires the bound, not a
// precise LRU order.
func (c *decisionCache) evictLocked(n int, currentGeneration uint64) {
	// First reclaim every stale entry regardless of the requested quota.
	c.items.Range(func(key, _ interface{}) bool {
		value, _ := c.items.Load(key)
		entry := value.(decisionEntry)
		if entry.generation != currentGeneration {
			c.items.Delete(key)
			c.size--
		}
		return true
	})

	// Then, if room is still needed, drop current-generation entries up to n.
	if n <= 0 {
		return
	}
	removed := 0
	c.items.Range(func(key, _ interface{}) bool {
		if removed >= n {
			return false
		}
		c.items.Delete(key)
		c.size--
		removed++
		return true
	})
}

// invalidate advances the generation so every previously cached decision is
// instantly unreachable. Stale entries are reclaimed lazily on the next eviction
// or clear.
func (c *decisionCache) invalidate() {
	atomic.AddUint64(&c.generation, 1)
}

// clear drops every entry and re-centers the cache. It is used when the whole
// policy is reloaded. Clearing also recovers the cache from an unhealthy state.
func (c *decisionCache) clear() {
	c.mu.Lock()
	c.items.Range(func(key, _ interface{}) bool {
		c.items.Delete(key)
		return true
	})
	c.size = 0
	c.mu.Unlock()

	atomic.StoreInt32(&c.unhealthy, 0)
}

// markUnhealthy forces every subsequent lookup to miss until a successful clear.
func (c *decisionCache) markUnhealthy() {
	atomic.StoreInt32(&c.unhealthy, 1)
	c.invalidate()
}

// len reports the number of stored entries, including stale and expired ones not
// yet reclaimed.
func (c *decisionCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.size
}

// doSingleFlight collapses concurrent misses for the same key onto one
// evaluation. The first caller runs evaluate; the rest block and share its
// result, so a cold cache or an invalidation never triggers a permission
// stampede.
func (c *decisionCache) doSingleFlight(key string, evaluate func() (bool, error)) (bool, error) {
	c.flightMu.Lock()
	if call, ok := c.flight[key]; ok {
		c.flightMu.Unlock()
		call.wg.Wait()
		return call.ok, call.err
	}
	call := &inFlightCall{}
	call.wg.Add(1)
	c.flight[key] = call
	c.flightMu.Unlock()

	call.ok, call.err = evaluate()
	call.wg.Done()

	c.flightMu.Lock()
	delete(c.flight, key)
	c.flightMu.Unlock()
	return call.ok, call.err
}
