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

import "github.com/casbin/casbin/v3/persist"

// ReadLock acquires the shared state lock. Callers that need a consistent view
// of the policy across several reads (for example checking a role binding and
// then enforcing against it) can bracket those reads with ReadLock/ReadUnlock.
// Individual Enforcer reads are already safe to call without it.
func (e *Enforcer) ReadLock() {
	e.stateLock.RLock()
}

// ReadUnlock releases the shared state lock acquired with ReadLock.
func (e *Enforcer) ReadUnlock() {
	e.stateLock.RUnlock()
}

// withWriteLockFor runs a policy mutation described by op while holding the
// exclusive state lock, reporting the concrete operation to the write hook on
// success so direct writes are audited with the same detail as transactions.
func (e *Enforcer) withWriteLockFor(op persist.PolicyOperation, fn func() (bool, error)) (bool, error) {
	e.stateLock.Lock()
	defer e.stateLock.Unlock()
	ok, err := fn()
	if err == nil && ok && e.afterPolicyWrite != nil {
		e.afterPolicyWrite([]persist.PolicyOperation{op})
	}
	return ok, err
}
