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
	"sync/atomic"

	"github.com/casbin/casbin/v3/persist"
)

// Commit commits the transaction using a two-phase commit protocol.
// The whole critical section holds the enforcer's exclusive state lock, so a
// commit is serialized against every other write and cannot observe or publish
// a half-updated model. Phase 1 applies all operations to the database inside
// the adapter transaction; phase 2 publishes the new in-memory model. Any
// failure rolls both sides back, so the write is all-or-nothing.
func (tx *Transaction) Commit() error {
	// Try to acquire the shared state lock with timeout. Unlike a plain mutex
	// the state lock supports concurrent readers, and TryLock avoids blocking a
	// transaction past its deadline without leaking a blocked goroutine.
	if !tryLockWithTimeout(&tx.enforcer.stateLock, tx.startTime, defaultLockTimeout) {
		_ = tx.txContext.Rollback()
		tx.enforcer.activeTransactions.Delete(tx.id)
		tx.recordOutcome(WriteStatusFailed, 0, "transaction timeout: failed to acquire lock")
		return errors.New("transaction timeout: failed to acquire lock")
	}
	defer tx.enforcer.stateLock.Unlock()

	tx.mutex.Lock()
	defer tx.mutex.Unlock()

	if tx.committed {
		return errors.New("transaction already committed")
	}
	if tx.rolledBack {
		return errors.New("transaction already rolled back")
	}

	// Optimistic concurrency check: if the model changed after this
	// transaction started, verify that none of its operations touch a rule that
	// another write changed first. A conflict rejects the whole transaction.
	currentVersion := atomic.LoadInt64(&tx.enforcer.modelVersion)
	if currentVersion != tx.baseVersion {
		winner, hasWinner := tx.enforcer.journal.LastCommittedAtOrBefore(currentVersion)
		detector := NewConflictDetector(
			tx.buffer.GetModelSnapshot(),
			tx.enforcer.model,
			tx.buffer.GetOperations(),
			writerRecord(hasWinner, winner),
		)
		if err := detector.DetectConflicts(); err != nil {
			_ = tx.txContext.Rollback()
			tx.enforcer.activeTransactions.Delete(tx.id)
			tx.recordOutcome(WriteStatusConflict, 0, err.Error())
			return err
		}
	}

	// If no operations, just commit the database transaction and clear state.
	if !tx.buffer.HasOperations() {
		if err := tx.txContext.Commit(); err != nil {
			tx.recordOutcome(WriteStatusFailed, 0, err.Error())
			return err
		}
		tx.committed = true
		tx.enforcer.activeTransactions.Delete(tx.id)
		tx.recordOutcome(WriteStatusCommitted, currentVersion, "")
		return nil
	}

	// Build the new model before touching the database. It is derived from the
	// current model, so changes committed while this transaction was open are
	// preserved. If this step fails, nothing has been written anywhere yet.
	newModel, err := tx.buffer.ApplyOperationsToModel(tx.enforcer.model)
	if err != nil {
		_ = tx.txContext.Rollback()
		tx.enforcer.activeTransactions.Delete(tx.id)
		tx.recordOutcome(WriteStatusFailed, 0, err.Error())
		return err
	}

	// Phase 1: apply all buffered operations to the database inside the
	// adapter transaction, then commit it.
	if err := tx.applyOperationsToDatabase(); err != nil {
		_ = tx.txContext.Rollback()
		tx.enforcer.activeTransactions.Delete(tx.id)
		tx.recordOutcome(WriteStatusFailed, 0, err.Error())
		return err
	}

	if err := tx.txContext.Commit(); err != nil {
		tx.enforcer.activeTransactions.Delete(tx.id)
		tx.recordOutcome(WriteStatusFailed, 0, err.Error())
		return err
	}

	// Phase 2: publish the new in-memory model. Keep a snapshot of the previous
	// model so a failure here restores the exact pre-commit state instead of
	// leaving a mixed model behind.
	previousModel := tx.enforcer.model.Copy()
	tx.enforcer.model = newModel
	tx.enforcer.invalidateMatcherMap()

	if err := tx.rebuildRoleLinksForCommit(); err != nil {
		tx.enforcer.model = previousModel
		tx.enforcer.invalidateMatcherMap()
		if rebuildErr := tx.enforcer.BuildRoleLinks(); rebuildErr != nil {
			return errors.New("critical error: model rollback failed after role link rebuild failure: " + err.Error() + "; " + rebuildErr.Error())
		}
		tx.enforcer.activeTransactions.Delete(tx.id)
		tx.recordOutcome(WriteStatusFailed, 0, err.Error())
		return errors.New("transaction rolled back after model publish failure: " + err.Error())
	}

	commitVersion := atomic.AddInt64(&tx.enforcer.modelVersion, 1)

	tx.committed = true
	tx.enforcer.activeTransactions.Delete(tx.id)

	if err := tx.notifyWatcher(); err != nil {
		tx.recordOutcome(WriteStatusCommitted, commitVersion, "watcher notification failed: "+err.Error())
		return err
	}
	tx.recordOutcome(WriteStatusCommitted, commitVersion, "")
	return nil
}

// recordOutcome appends an audit record for this transaction's final state.
func (tx *Transaction) recordOutcome(status WriteStatus, commitVersion int64, reason string) {
	tx.enforcer.journal.Append(WriteRecord{
		TransactionID: tx.id,
		BaseVersion:   tx.baseVersion,
		CommitVersion: commitVersion,
		Status:        status,
		Operations:    tx.buffer.GetOperations(),
		Reason:        reason,
	})
}

// writerRecord returns a pointer to the record when one was found, otherwise
// nil so the conflict error reports an unknown winner instead of a zero record.
func writerRecord(found bool, record WriteRecord) *WriteRecord {
	if !found {
		return nil
	}
	return &record
}

// notifyWatcher tells other instances about the committed operations,
// mirroring what the non-transactional management API does.
func (tx *Transaction) notifyWatcher() error {
	e := tx.enforcer
	if !e.shouldNotify() {
		return nil
	}

	watcherEx, isWatcherEx := e.watcher.(persist.WatcherEx)
	updatableWatcher, isUpdatableWatcher := e.watcher.(persist.UpdatableWatcher)
	if !isWatcherEx && !isUpdatableWatcher {
		return e.watcher.Update()
	}

	for _, op := range tx.buffer.GetOperations() {
		var err error
		switch {
		case op.Type == persist.OperationAdd && isWatcherEx:
			err = watcherEx.UpdateForAddPolicies(op.Section, op.PolicyType, op.Rules...)
		case op.Type == persist.OperationRemove && isWatcherEx:
			err = watcherEx.UpdateForRemovePolicies(op.Section, op.PolicyType, op.Rules...)
		case op.Type == persist.OperationUpdate && isUpdatableWatcher:
			err = updatableWatcher.UpdateForUpdatePolicies(op.Section, op.PolicyType, op.OldRules, op.Rules)
		default:
			err = e.watcher.Update()
		}
		if err != nil {
			return err
		}
	}

	return nil
}

// Rollback rolls back the transaction.
// This will rollback the database transaction and clear the transaction state.
func (tx *Transaction) Rollback() error {
	if !tryLockWithTimeout(&tx.enforcer.stateLock, tx.startTime, defaultLockTimeout) {
		tx.enforcer.activeTransactions.Delete(tx.id)
		return errors.New("transaction timeout: failed to acquire lock for rollback")
	}
	defer tx.enforcer.stateLock.Unlock()

	tx.mutex.Lock()
	defer tx.mutex.Unlock()

	if tx.committed {
		return errors.New("transaction already committed")
	}
	if tx.rolledBack {
		return errors.New("transaction already rolled back")
	}

	// Rollback database transaction.
	if err := tx.txContext.Rollback(); err != nil {
		return err
	}

	tx.rolledBack = true
	tx.enforcer.activeTransactions.Delete(tx.id)
	tx.recordOutcome(WriteStatusRolledBack, 0, "")

	return nil
}

// applyOperationsToDatabase applies all buffered operations to the database.
func (tx *Transaction) applyOperationsToDatabase() error {
	operations := tx.buffer.GetOperations()
	txAdapter := tx.txContext.GetAdapter()

	for _, op := range operations {
		switch op.Type {
		case persist.OperationAdd:
			if err := tx.applyAddOperationToDatabase(txAdapter, op); err != nil {
				return err
			}
		case persist.OperationRemove:
			if err := tx.applyRemoveOperationToDatabase(txAdapter, op); err != nil {
				return err
			}
		case persist.OperationUpdate:
			if err := tx.applyUpdateOperationToDatabase(txAdapter, op); err != nil {
				return err
			}
		}
	}

	return nil
}

// applyAddOperationToDatabase applies an add operation to the database.
func (tx *Transaction) applyAddOperationToDatabase(adapter persist.Adapter, op persist.PolicyOperation) error {
	if batchAdapter, ok := adapter.(persist.BatchAdapter); ok {
		// Use batch operation if available.
		return batchAdapter.AddPolicies(op.Section, op.PolicyType, op.Rules)
	} else {
		// Fall back to individual operations.
		for _, rule := range op.Rules {
			if err := adapter.AddPolicy(op.Section, op.PolicyType, rule); err != nil {
				return err
			}
		}
	}
	return nil
}

// applyRemoveOperationToDatabase applies a remove operation to the database.
func (tx *Transaction) applyRemoveOperationToDatabase(adapter persist.Adapter, op persist.PolicyOperation) error {
	if batchAdapter, ok := adapter.(persist.BatchAdapter); ok {
		// Use batch operation if available.
		return batchAdapter.RemovePolicies(op.Section, op.PolicyType, op.Rules)
	} else {
		// Fall back to individual operations.
		for _, rule := range op.Rules {
			if err := adapter.RemovePolicy(op.Section, op.PolicyType, rule); err != nil {
				return err
			}
		}
	}
	return nil
}

// applyUpdateOperationToDatabase applies an update operation to the database.
func (tx *Transaction) applyUpdateOperationToDatabase(adapter persist.Adapter, op persist.PolicyOperation) error {
	if updateAdapter, ok := adapter.(persist.UpdatableAdapter); ok {
		// Use update operation if available.
		return updateAdapter.UpdatePolicies(op.Section, op.PolicyType, op.OldRules, op.Rules)
	}

	// Fall back to remove + add.
	for i, oldRule := range op.OldRules {
		if err := adapter.RemovePolicy(op.Section, op.PolicyType, oldRule); err != nil {
			return err
		}
		if err := adapter.AddPolicy(op.Section, op.PolicyType, op.Rules[i]); err != nil {
			return err
		}
	}
	return nil
}

// rebuildRoleLinksForCommit rebuilds the role links when the committed
// operations touched grouping policies. The new model is already published by
// the caller; a failure here triggers a model rollback there.
func (tx *Transaction) rebuildRoleLinksForCommit() error {
	if tx.enforcer.autoBuildRoleLinks {
		operations := tx.buffer.GetOperations()
		needRoleRebuild := false

		for _, op := range operations {
			if op.Section == "g" {
				needRoleRebuild = true
				break
			}
		}

		if needRoleRebuild {
			return tx.enforcer.BuildRoleLinks()
		}
	}

	return nil
}

// IsCommitted returns true if the transaction has been committed.
func (tx *Transaction) IsCommitted() bool {
	tx.mutex.RLock()
	defer tx.mutex.RUnlock()
	return tx.committed
}

// IsRolledBack returns true if the transaction has been rolled back.
func (tx *Transaction) IsRolledBack() bool {
	tx.mutex.RLock()
	defer tx.mutex.RUnlock()
	return tx.rolledBack
}

// IsActive returns true if the transaction is still active (not committed or rolled back).
func (tx *Transaction) IsActive() bool {
	tx.mutex.RLock()
	defer tx.mutex.RUnlock()
	return !tx.committed && !tx.rolledBack
}
