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
	"sync"
	"sync/atomic"
	"time"

	"github.com/casbin/casbin/v3/persist/cache"
)

// SyncedCachedEnforcer wraps Enforcer and provides decision sync cache.
type SyncedCachedEnforcer struct {
	*SyncedEnforcer
	decisions   *decisionCache
	backend     cache.Cache
	locker      *sync.RWMutex
	enableCache int32
	// syncedPolicyVersion is the policy version already reflected by decisions.
	syncedPolicyVersion uint64
	expireTime          time.Duration
}

// NewSyncedCachedEnforcer creates a sync cached enforcer via file or DB.
func NewSyncedCachedEnforcer(params ...interface{}) (*SyncedCachedEnforcer, error) {
	e := &SyncedCachedEnforcer{}
	var err error
	e.SyncedEnforcer, err = NewSyncedEnforcer(params...)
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
func (e *SyncedCachedEnforcer) EnableCache(enableCache bool) {
	var enabled int32
	if enableCache {
		enabled = 1
	}
	atomic.StoreInt32(&e.enableCache, enabled)
}

func (e *SyncedCachedEnforcer) ttl() time.Duration {
	return e.expireTime
}

// Enforce decides whether a "subject" can access a "object" with the operation "action", input parameters are usually: (sub, obj, act).
// if rvals is not string , ignore the cache.
func (e *SyncedCachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) == 0 || !e.enabled {
		return e.SyncedEnforcer.Enforce(rvals...)
	}

	key, ok := e.getKey(rvals...)
	if !ok {
		return e.SyncedEnforcer.Enforce(rvals...)
	}

	e.syncCacheGeneration()

	if e.decisions != nil {
		return e.enforceWithDecisionCache(key, rvals...)
	}
	return e.enforceWithBackendCache(key, rvals...)
}

// enforceWithDecisionCache serves the lock-free, generation-tagged fast path.
func (e *SyncedCachedEnforcer) enforceWithDecisionCache(key string, rvals ...interface{}) (bool, error) {
	generation := e.decisions.snapshotGeneration()
	if value, hit := e.decisions.lookup(generation, key); hit {
		return value, nil
	}

	return e.decisions.doSingleFlight(key, func() (bool, error) {
		if value, hit := e.decisions.lookup(generation, key); hit {
			return value, nil
		}
		result, err := e.SyncedEnforcer.Enforce(rvals...)
		if err != nil {
			return false, err
		}
		e.decisions.store(generation, key, result, e.ttl())
		return result, nil
	})
}

// enforceWithBackendCache keeps the user-supplied cache.Cache path working and
// falls back to strong enforcement when the backend returns an unexpected error.
func (e *SyncedCachedEnforcer) enforceWithBackendCache(key string, rvals ...interface{}) (bool, error) {
	if result, err := e.backend.Get(key); err == nil {
		return result, nil
	} else if err != cache.ErrNoSuchKey {
		return e.SyncedEnforcer.Enforce(rvals...)
	}

	result, err := e.SyncedEnforcer.Enforce(rvals...)
	if err != nil {
		return false, err
	}
	if err := e.backend.Set(key, result, e.ttl()); err != nil {
		return result, nil
	}
	return result, nil
}

func (e *SyncedCachedEnforcer) LoadPolicy() error {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.invalidateDecisionCache()
		if e.backend != nil {
			if err := e.backend.Clear(); err != nil {
				return fmt.Errorf("%w: %v", ErrCacheUnhealthy, err)
			}
		}
	}
	return e.SyncedEnforcer.LoadPolicy()
}

func (e *SyncedCachedEnforcer) AddPolicy(params ...interface{}) (bool, error) {
	if ok, err := e.checkOneAndRemoveCache(params...); !ok {
		return ok, err
	}
	return e.SyncedEnforcer.AddPolicy(params...)
}

func (e *SyncedCachedEnforcer) AddPolicies(rules [][]string) (bool, error) {
	if ok, err := e.checkManyAndRemoveCache(rules); !ok {
		return ok, err
	}
	return e.SyncedEnforcer.AddPolicies(rules)
}

func (e *SyncedCachedEnforcer) RemovePolicy(params ...interface{}) (bool, error) {
	if ok, err := e.checkOneAndRemoveCache(params...); !ok {
		return ok, err
	}
	return e.SyncedEnforcer.RemovePolicy(params...)
}

func (e *SyncedCachedEnforcer) RemovePolicies(rules [][]string) (bool, error) {
	if ok, err := e.checkManyAndRemoveCache(rules); !ok {
		return ok, err
	}
	return e.SyncedEnforcer.RemovePolicies(rules)
}

// SetExpireTime sets how long a cached decision stays valid.
func (e *SyncedCachedEnforcer) SetExpireTime(expireTime time.Duration) {
	e.locker.Lock()
	defer e.locker.Unlock()
	e.expireTime = expireTime
}

// SetCache replaces the decision cache with a user-supplied, concurrency-safe
// cache.Cache. Passing nil restores the built-in generation-tagged decision cache.
func (e *SyncedCachedEnforcer) SetCache(c cache.Cache) {
	e.locker.Lock()
	defer e.locker.Unlock()
	if c == nil {
		e.backend = nil
		e.decisions = newDecisionCache(DefaultDecisionCacheSize)
		return
	}
	e.backend = c
	e.decisions = nil
}

func (e *SyncedCachedEnforcer) getKey(params ...interface{}) (string, bool) {
	return GetCacheKey(params...)
}

// InvalidateCache deletes all the existing cached decisions and advances the
// generation, so a decision cached before this call can never be served again.
func (e *SyncedCachedEnforcer) InvalidateCache() error {
	e.invalidateDecisionCache()
	if e.backend != nil {
		if err := e.backend.Clear(); err != nil {
			return fmt.Errorf("%w: %v", ErrCacheUnhealthy, err)
		}
	}
	return nil
}

func (e *SyncedCachedEnforcer) checkOneAndRemoveCache(params ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.invalidateDecisionCache()
		if key, ok := e.getKey(params...); ok && e.backend != nil {
			if err := e.backend.Delete(key); err != nil && err != cache.ErrNoSuchKey {
				return false, err
			}
		}
	}
	return true, nil
}

func (e *SyncedCachedEnforcer) checkManyAndRemoveCache(rules [][]string) (bool, error) {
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
	return true, nil
}

// syncCacheGeneration advances the decision generation whenever the policy
// version moved past the version already reflected by the cached decisions.
func (e *SyncedCachedEnforcer) syncCacheGeneration() {
	if e.decisions == nil {
		return
	}
	target := e.getPolicyVersion()
	if target <= atomic.LoadUint64(&e.syncedPolicyVersion) {
		return
	}
	e.decisions.invalidate()
	atomic.StoreUint64(&e.syncedPolicyVersion, target)
}

func (e *SyncedCachedEnforcer) invalidateDecisionCache() {
	if e.decisions != nil {
		e.decisions.invalidate()
	}
	atomic.StoreUint64(&e.syncedPolicyVersion, e.getPolicyVersion())
}
