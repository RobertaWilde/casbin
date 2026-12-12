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
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/casbin/casbin/v3/persist/cache"
)

// CachedEnforcer wraps Enforcer and provides decision cache.
type CachedEnforcer struct {
	*Enforcer
	decisions   *decisionCache
	backend     cache.Cache
	locker      *sync.RWMutex
	enableCache int32
	// syncedPolicyVersion is the policy version already reflected by decisions.
	// It is accessed atomically, so it stays first to be 64-bit aligned on
	// 32-bit platforms.
	syncedPolicyVersion uint64
	expireTime          time.Duration
	// concurrentCache reports whether the user-supplied backend is safe for
	// concurrent use, so reading it needs no lock. The built-in decision cache
	// is always concurrent-safe.
	concurrentCache bool
}

type CacheableParam interface {
	GetCacheKey() string
}

// NewCachedEnforcer creates a cached enforcer via file or DB.
func NewCachedEnforcer(params ...interface{}) (*CachedEnforcer, error) {
	e := &CachedEnforcer{}
	var err error
	e.Enforcer, err = NewEnforcer(params...)
	if err != nil {
		return nil, err
	}

	e.enableCache = 1
	e.decisions = newDecisionCache(DefaultDecisionCacheSize)
	e.locker = new(sync.RWMutex)
	e.syncedPolicyVersion = e.getPolicyVersion()
	return e, nil
}

// EnableCache determines whether to enable cache on Enforce(). When enableCache is enabled, cached result (true | false) will be returned for previous decisions.
func (e *CachedEnforcer) EnableCache(enableCache bool) {
	var enabled int32
	if enableCache {
		enabled = 1
	}
	atomic.StoreInt32(&e.enableCache, enabled)
}

func (e *CachedEnforcer) ttl() time.Duration {
	return e.expireTime
}

// Enforce decides whether a "subject" can access a "object" with the operation "action", input parameters are usually: (sub, obj, act).
// if rvals is not string , ignore the cache.
func (e *CachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) == 0 || !e.enabled {
		return e.Enforcer.Enforce(rvals...)
	}

	key, ok := e.getKey(rvals...)
	if !ok {
		return e.Enforcer.Enforce(rvals...)
	}

	// Refresh the decision generation from the policy version first. A policy
	// mutation bumps the version synchronously; advancing the generation here
	// makes every decision cached under the old policy unreachable before the
	// lookup below runs.
	e.syncCacheGeneration()

	if e.decisions != nil {
		return e.enforceWithDecisionCache(key, rvals...)
	}
	return e.enforceWithBackendCache(key, rvals...)
}

// enforceWithDecisionCache serves the lock-free, generation-tagged fast path.
func (e *CachedEnforcer) enforceWithDecisionCache(key string, rvals ...interface{}) (bool, error) {
	generation := e.decisions.snapshotGeneration()
	if value, hit := e.decisions.lookup(generation, key); hit {
		return value, nil
	}

	// A miss is a first-time request, an expired entry, or a generation change.
	// Single-flight collapses concurrent misses onto one evaluation.
	return e.decisions.doSingleFlight(key, func() (bool, error) {
		// Re-check after acquiring the slot: a queued goroutine may find the
		// entry already filled by the leader.
		if value, hit := e.decisions.lookup(generation, key); hit {
			return value, nil
		}
		result, err := e.Enforcer.Enforce(rvals...)
		if err != nil {
			return false, err
		}
		e.decisions.store(generation, key, result, e.ttl())
		return result, nil
	})
}

// enforceWithBackendCache keeps the user-supplied cache.Cache path working. It
// mirrors the generation guarantee of the built-in cache and falls back to
// strong enforcement when the backend returns an unexpected error.
func (e *CachedEnforcer) enforceWithBackendCache(key string, rvals ...interface{}) (bool, error) {
	if e.concurrentCache {
		if result, err := e.backend.Get(key); err == nil {
			return result, nil
		} else if err != cache.ErrNoSuchKey {
			return e.Enforcer.Enforce(rvals...)
		}
	} else {
		e.locker.RLock()
		result, err := e.backend.Get(key)
		e.locker.RUnlock()
		if err == nil {
			return result, nil
		} else if err != cache.ErrNoSuchKey {
			return e.Enforcer.Enforce(rvals...)
		}
	}

	result, err := e.Enforcer.Enforce(rvals...)
	if err != nil {
		return false, err
	}
	if e.concurrentCache {
		err = e.backend.Set(key, result, e.ttl())
	} else {
		e.locker.Lock()
		err = e.backend.Set(key, result, e.ttl())
		e.locker.Unlock()
	}
	if err != nil {
		// Never fail an authorization because the cache could not be written.
		return result, nil
	}
	return result, nil
}

func (e *CachedEnforcer) LoadPolicy() error {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.invalidateDecisionCache()
		if e.backend != nil {
			if err := e.backend.Clear(); err != nil {
				return fmt.Errorf("%w: %v", ErrCacheUnhealthy, err)
			}
		}
	}
	return e.Enforcer.LoadPolicy()
}

func (e *CachedEnforcer) RemovePolicy(params ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.invalidateDecisionCache()
		if key, ok := e.getKey(params...); ok && e.backend != nil {
			if err := e.backend.Delete(key); err != nil && err != cache.ErrNoSuchKey {
				return false, err
			}
		}
	}
	return e.Enforcer.RemovePolicy(params...)
}

func (e *CachedEnforcer) RemovePolicies(rules [][]string) (bool, error) {
	if len(rules) != 0 && atomic.LoadInt32(&e.enableCache) != 0 {
		e.invalidateDecisionCache()
		if e.backend != nil {
			for _, rule := range rules {
				irule := make([]interface{}, len(rule))
				for i, param := range rule {
					irule[i] = param
				}
				if key, ok := e.getKey(irule...); ok {
					if err := e.backend.Delete(key); err != nil && err != cache.ErrNoSuchKey {
						return false, err
					}
				}
			}
		}
	}
	return e.Enforcer.RemovePolicies(rules)
}

// SetExpireTime sets how long a cached decision stays valid. Zero means a
// decision only ages out on a policy change or explicit invalidation.
func (e *CachedEnforcer) SetExpireTime(expireTime time.Duration) {
	e.locker.Lock()
	defer e.locker.Unlock()
	e.expireTime = expireTime
}

// SetCache replaces the decision cache with a user-supplied cache.Cache. A cache
// that is not safe for concurrent use is only accessed under a lock. Passing nil
// restores the built-in generation-tagged decision cache.
func (e *CachedEnforcer) SetCache(c cache.Cache) {
	if c == nil {
		e.backend = nil
		e.decisions = newDecisionCache(DefaultDecisionCacheSize)
		e.concurrentCache = false
		return
	}
	e.backend = c
	e.decisions = nil
	e.concurrentCache = isConcurrentCache(c)
}

func isConcurrentCache(c cache.Cache) bool {
	switch c.(type) {
	case *cache.ConcurrentCache, *cache.SyncCache:
		return true
	default:
		return false
	}
}

func (e *CachedEnforcer) getKey(params ...interface{}) (string, bool) {
	return GetCacheKey(params...)
}

// InvalidateCache deletes all the existing cached decisions and advances the
// generation, so a decision cached before this call can never be served again.
func (e *CachedEnforcer) InvalidateCache() error {
	e.invalidateDecisionCache()
	if e.backend != nil {
		e.locker.Lock()
		err := e.backend.Clear()
		e.locker.Unlock()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrCacheUnhealthy, err)
		}
	}
	return nil
}

type cacheKeyPart struct {
	kind  byte
	value string
}

// GetCacheKey length-prefixes each part so that different requests never share a key.
func GetCacheKey(params ...interface{}) (string, bool) {
	var partsBuf [8]cacheKeyPart
	parts := partsBuf[:0]
	size := 0
	for _, param := range params {
		var part cacheKeyPart
		switch typedParam := param.(type) {
		case string:
			part = cacheKeyPart{kind: 's', value: typedParam}
		case CacheableParam:
			part = cacheKeyPart{kind: 'c', value: typedParam.GetCacheKey()}
		default:
			return "", false
		}
		parts = append(parts, part)
		size += len(part.value) + decimalLen(len(part.value)) + 2
	}

	key := strings.Builder{}
	key.Grow(size)
	var lengthBuf [20]byte
	for _, part := range parts {
		key.WriteByte(part.kind)
		key.Write(strconv.AppendInt(lengthBuf[:0], int64(len(part.value)), 10))
		key.WriteByte(':')
		key.WriteString(part.value)
	}
	return key.String(), true
}

func decimalLen(n int) int {
	length := 1
	for ; n >= 10; n /= 10 {
		length++
	}
	return length
}

// ClearPolicy clears all policy.
func (e *CachedEnforcer) ClearPolicy() {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.invalidateDecisionCache()
		if e.backend != nil {
			if err := e.backend.Clear(); err != nil {
				return
			}
		}
	}
	e.Enforcer.ClearPolicy()
}

// syncCacheGeneration advances the decision generation whenever the policy
// version moved past the version already reflected by the cached decisions.
func (e *CachedEnforcer) syncCacheGeneration() {
	if e.decisions == nil {
		return
	}
	target := e.getPolicyVersion()
	if target <= atomic.LoadUint64(&e.syncedPolicyVersion) {
		return
	}
	// Every missed version step is collapsed into one generation bump: all
	// decisions older than target are equally invalid.
	e.decisions.invalidate()
	atomic.StoreUint64(&e.syncedPolicyVersion, target)
}

// invalidateDecisionCache advances the generation and marks the current policy
// version as reflected, so subsequent decisions are cached under the new
// generation. The built-in invalidation is a single atomic add that cannot fail.
func (e *CachedEnforcer) invalidateDecisionCache() {
	if e.decisions != nil {
		e.decisions.invalidate()
	}
	atomic.StoreUint64(&e.syncedPolicyVersion, e.getPolicyVersion())
}
