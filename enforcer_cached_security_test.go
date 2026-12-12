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
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/casbin/casbin/v3/persist/cache"
)

// revocationWatcher delivers a push event the way a real watcher would, without
// any polling. The wrapped callback performs the policy reload.
type revocationWatcher struct {
	callback func(string)
	delay    time.Duration
}

func (w *revocationWatcher) SetUpdateCallback(cb func(string)) error {
	w.callback = cb
	return nil
}

func (w *revocationWatcher) Update() error {
	if w.delay > 0 {
		time.Sleep(w.delay)
	}
	if w.callback != nil {
		w.callback("")
	}
	return nil
}

func (w *revocationWatcher) Close() {}

// publisherWatcher stands in for the local node's watcher: it publishes events
// to the bus but never reloads its own policy, matching real bus semantics where
// a node does not receive the events it emitted.
type publisherWatcher struct {
	published int
}

func (w *publisherWatcher) SetUpdateCallback(func(string)) error { return nil }
func (w *publisherWatcher) Update() error {
	w.published++
	return nil
}
func (w *publisherWatcher) Close() {}

// failingCache is a cache.Cache whose Clear fails, to exercise the strong-check
// fallback when invalidation cannot be committed.
type failingCache struct {
	clearErr error
}

func (f *failingCache) Set(string, bool, ...interface{}) error { return nil }
func (f *failingCache) Get(string) (bool, error)               { return false, cache.ErrNoSuchKey }
func (f *failingCache) Delete(string) error                    { return nil }
func (f *failingCache) Clear() error                           { return f.clearErr }

// TestRevocationEffectiveWithinOneSecond verifies that after a role revocation
// the cached "allow" decision can never be served again. The whole revoke plus
// re-decide cycle must complete well inside one second.
func TestRevocationEffectiveWithinOneSecond(t *testing.T) {
	e, err := NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	if ok, _ := e.Enforce("alice", "data2", "read"); !ok {
		t.Fatal("alice should read data2 before revocation")
	}
	// Warm the decision cache.
	if ok, _ := e.Enforce("alice", "data2", "read"); !ok {
		t.Fatal("cached decision should still allow")
	}

	start := time.Now()
	if _, err := e.RemoveGroupingPolicy("alice", "data2_admin"); err != nil {
		t.Fatal(err)
	}
	ok, err := e.Enforce("alice", "data2", "read")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("stale allow served after role revocation")
	}
	if elapsed >= time.Second {
		t.Fatalf("revocation took %v, want < 1s", elapsed)
	}

	// Repeated checks must never flip back to allow.
	for i := 0; i < 100; i++ {
		if allowed, _ := e.Enforce("alice", "data2", "read"); allowed {
			t.Fatalf("iteration %d served a stale permission", i)
		}
	}
}

// TestEnforceP99UnderThreeMilliseconds measures the cached decision path. P99
// must stay below 3 ms; the hot path only takes an atomic snapshot and a map load.
func TestEnforceP99UnderThreeMilliseconds(t *testing.T) {
	e, err := NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Enforce("alice", "data2", "read"); err != nil {
		t.Fatal(err)
	}

	const samples = 2000
	latencies := make([]time.Duration, samples)
	for i := 0; i < samples; i++ {
		begin := time.Now()
		if ok, err := e.Enforce("alice", "data2", "read"); err != nil || !ok {
			t.Fatalf("unexpected decision %v, %v", ok, err)
		}
		latencies[i] = time.Since(begin)
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p99 := latencies[int(float64(samples)*0.99)]
	if p99 >= 3*time.Millisecond {
		t.Fatalf("P99 latency %v, want < 3ms", p99)
	}
	t.Logf("cached Enforce P99=%v max=%v", p99, latencies[samples-1])
}

// TestInvalidationFailureFallsBackToStrongCheck verifies that when the cache
// backend cannot be invalidated, the enforcer degrades to evaluating the live
// policy instead of serving stale decisions.
func TestInvalidationFailureFallsBackToStrongCheck(t *testing.T) {
	e, err := NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.SetCache(&failingCache{clearErr: errors.New("cache backend unavailable")})

	if ok, _ := e.Enforce("alice", "data2", "read"); !ok {
		t.Fatal("alice should read data2 before revocation")
	}
	if _, err := e.RemoveGroupingPolicy("alice", "data2_admin"); err != nil {
		t.Fatal(err)
	}
	// Every decision now goes through strong enforcement because the backend
	// invalidation failed and the backend itself reports misses/errors.
	if ok, _ := e.Enforce("alice", "data2", "read"); ok {
		t.Fatal("stale allow served after invalidation failure; expected strong-check denial")
	}

	// An explicit invalidation surfaces the sentinel so callers can detect the
	// degraded mode.
	err = e.InvalidateCache()
	if !errors.Is(err, ErrCacheUnhealthy) {
		t.Fatalf("expected ErrCacheUnhealthy, got %v", err)
	}
}

// TestBuiltinCacheInvalidationFailureMarksUnhealthy exercises the built-in
// generation cache failure mode directly: an unhealthy cache serves nothing until
// a clear recovers it.
func TestBuiltinCacheInvalidationFailureMarksUnhealthy(t *testing.T) {
	c := newDecisionCache(8)
	c.store(c.snapshotGeneration(), "k", true, 0)
	if _, hit := c.lookup(c.snapshotGeneration(), "k"); !hit {
		t.Fatal("entry should be visible before failure")
	}

	c.markUnhealthy()
	if c.healthy() {
		t.Fatal("cache should be unhealthy after markUnhealthy")
	}
	if _, hit := c.lookup(c.snapshotGeneration(), "k"); hit {
		t.Fatal("unhealthy cache must not serve any entry")
	}

	c.clear()
	if !c.healthy() {
		t.Fatal("clear should restore the cache to a healthy state")
	}
	gen := c.snapshotGeneration()
	c.store(gen, "k2", false, 0)
	if value, hit := c.lookup(gen, "k2"); !hit || value {
		t.Fatal("recovered cache should serve freshly stored decisions")
	}
}

// TestConcurrentEnforceNoRaceAndNoStaleDecision hammers the decision cache from
// many goroutines. It covers the two phases that matter for cache correctness:
// concurrent reads against a warm generation, then concurrent reads after a
// revocation advanced the generation. No stale allow may leak and the run must
// be race-clean under -race.
func TestConcurrentEnforceNoRaceAndNoStaleDecision(t *testing.T) {
	e, err := NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if _, err := e.Enforce("alice", "data2", "read"); err != nil {
			t.Fatal(err)
		}
	}

	var violations int64
	var wg sync.WaitGroup

	// Phase 1: many concurrent reads of the warm, still-allowed decision.
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				allowed, err := e.Enforce("alice", "data2", "read")
				if err != nil {
					t.Error(err)
					return
				}
				if !allowed {
					t.Error("warm decision should stay allowed before revocation")
					return
				}
			}
		}()
	}
	wg.Wait()

	// The revocation itself runs while no Enforce is in flight, mirroring the
	// production contract that policy writes and the matcher are not mutated
	// concurrently with reads (see SyncedEnforcer).
	if _, err := e.RemoveGroupingPolicy("alice", "data2_admin"); err != nil {
		t.Fatal(err)
	}

	// Phase 2: every concurrent reader must now observe the denial. The old
	// generation entry can never be served under the advanced generation.
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				allowed, err := e.Enforce("alice", "data2", "read")
				if err != nil {
					t.Error(err)
					return
				}
				if allowed {
					atomic.AddInt64(&violations, 1)
				}
			}
		}()
	}
	wg.Wait()

	if violations != 0 {
		t.Fatalf("observed %d stale allow decisions after revocation", violations)
	}
	if ok, _ := e.Enforce("alice", "data2", "read"); ok {
		t.Fatal("final decision must deny after revocation")
	}
}

// TestWatcherPushInvalidatesRemoteInstance models two enforcers sharing a
// watcher bus. The revoking instance notifies the peer; the peer's cached allow
// must disappear on the next Enforce without any polling interval.
func TestWatcherPushInvalidatesRemoteInstance(t *testing.T) {
	policyFile := filepath.Join(t.TempDir(), "policy.csv")
	if err := os.WriteFile(policyFile, []byte("p, alice, data1, read\n"+
		"p, bob, data2, write\n"+
		"p, data2_admin, data2, read\n"+
		"p, data2_admin, data2, write\n"+
		"g, alice, data2_admin\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	local, err := NewCachedEnforcer("examples/rbac_model.conf", policyFile)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewCachedEnforcer("examples/rbac_model.conf", policyFile)
	if err != nil {
		t.Fatal(err)
	}

	localWatcher := &publisherWatcher{}
	remoteWatcher := &revocationWatcher{}
	if err := local.SetWatcher(localWatcher); err != nil {
		t.Fatal(err)
	}
	if err := remote.SetWatcher(remoteWatcher); err != nil {
		t.Fatal(err)
	}

	if ok, _ := remote.Enforce("alice", "data2", "read"); !ok {
		t.Fatal("remote should allow before revocation")
	}

	// Local revocation then a full persist, modelling a DB commit followed by a
	// watcher publication. The file adapter only supports whole-policy writes.
	if _, err := local.RemoveGroupingPolicy("alice", "data2_admin"); err != nil {
		t.Fatal(err)
	}
	if err := local.SavePolicy(); err != nil {
		t.Fatal(err)
	}
	if localWatcher.published == 0 {
		t.Fatal("local revocation should have published a watcher event")
	}

	// The watcher bus delivers the event to the remote instance. Its reload
	// callback (LoadPolicy) advances the remote decision generation as part of
	// the reload.
	start := time.Now()
	_ = remoteWatcher.Update()
	ok, err := remote.Enforce("alice", "data2", "read")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("remote served stale allow after watcher push")
	}
	if time.Since(start) >= time.Second {
		t.Fatal("remote convergence exceeded one second")
	}
}

// TestNoStalePermissionAcrossRepeatedRevocationCycles models long-running
// operation ("a week of changes") as many grant/revoke cycles. After every
// mutation the cached decision must match the live policy exactly, so a revoked
// permission can never be re-served regardless of how many generations pass.
func TestNoStalePermissionAcrossRepeatedRevocationCycles(t *testing.T) {
	e, err := NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	const cycles = 500
	for i := 0; i < cycles; i++ {
		// Grant phase.
		if _, err := e.AddGroupingPolicy("alice", "data2_admin"); err != nil {
			t.Fatalf("cycle %d grant: %v", i, err)
		}
		if ok, _ := e.Enforce("alice", "data2", "read"); !ok {
			t.Fatalf("cycle %d: expected allow right after grant", i)
		}
		// Repeated reads must keep agreeing with the live policy.
		for j := 0; j < 5; j++ {
			if ok, _ := e.Enforce("alice", "data2", "read"); !ok {
				t.Fatalf("cycle %d read %d: cached decision drifted to deny while granted", i, j)
			}
		}

		// Revoke phase.
		if _, err := e.RemoveGroupingPolicy("alice", "data2_admin"); err != nil {
			t.Fatalf("cycle %d revoke: %v", i, err)
		}
		for j := 0; j < 5; j++ {
			if ok, _ := e.Enforce("alice", "data2", "read"); ok {
				t.Fatalf("cycle %d read %d: stale allow served after revocation", i, j)
			}
		}
	}

	// The bounded cache must not have grown without limit across the cycles.
	if e.decisions.len() > DefaultDecisionCacheSize {
		t.Fatalf("cache grew to %d, beyond bound %d", e.decisions.len(), DefaultDecisionCacheSize)
	}
}

// TestGenerationInvalidationIsAtomic verifies that bumping the generation makes
// every prior entry unreachable immediately, even though the old entries are only
// reclaimed lazily.
func TestGenerationInvalidationIsAtomic(t *testing.T) {
	c := newDecisionCache(0)
	first := c.snapshotGeneration()
	c.store(first, "a", true, 0)
	c.store(first, "b", true, 0)

	c.invalidate()
	second := c.snapshotGeneration()
	if second == first {
		t.Fatal("invalidate must advance the generation")
	}
	// Even a lookup that presents the new generation cannot see an entry that was
	// written for the old one.
	if _, hit := c.lookup(second, "a"); hit {
		t.Fatal("stale entry leaked into the new generation")
	}
	if _, hit := c.lookup(second, "b"); hit {
		t.Fatal("every old-generation entry must be unreachable under the new generation")
	}

	c.store(second, "a", false, 0)
	if value, hit := c.lookup(second, "a"); !hit || value {
		t.Fatal("new-generation entry should be served")
	}
}

// TestDecisionCacheBoundedAndReclaimsStaleEntries verifies that the cache never
// exceeds its bound and that entries from retired generations are reclaimed
// instead of accumulating across repeated invalidations.
func TestDecisionCacheBoundedAndReclaimsStaleEntries(t *testing.T) {
	const bound = 4
	c := newDecisionCache(bound)

	// Fill the first generation.
	first := c.snapshotGeneration()
	for i := 0; i < bound; i++ {
		c.store(first, string(rune('a'+i)), true, 0)
	}
	if c.len() != bound {
		t.Fatalf("len=%d, want %d", c.len(), bound)
	}

	// A new generation writes the same keys. The old entries must not double the
	// footprint once the bound forces eviction.
	c.invalidate()
	second := c.snapshotGeneration()
	for i := 0; i < bound; i++ {
		c.store(second, "g2-"+string(rune('a'+i)), false, 0)
	}
	if c.len() > bound {
		t.Fatalf("cache exceeded its bound: len=%d bound=%d", c.len(), bound)
	}

	// Force several more generations and confirm the footprint stays bounded.
	for g := 0; g < 10; g++ {
		c.invalidate()
		gen := c.snapshotGeneration()
		for i := 0; i < bound; i++ {
			c.store(gen, "g"+strconv.Itoa(g+3)+"-"+string(rune('a'+i)), true, 0)
		}
	}
	if c.len() > bound {
		t.Fatalf("stale entries accumulated: len=%d bound=%d", c.len(), bound)
	}

	c.clear()
	if c.len() != 0 {
		t.Fatalf("len after clear=%d, want 0", c.len())
	}
}
