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

	"github.com/casbin/casbin/v3/model"
	"github.com/casbin/casbin/v3/persist"
)

// ConflictError now carries the identity of the winning write.
type ConflictError struct {
	Operation persist.PolicyOperation
	Reason    string
	// WinnerID is the ID of the transaction that committed the conflicting
	// write first. It is empty when the winner was a non-transactional write.
	WinnerID string
	// WinnerVersion is the model version published by the winning write.
	WinnerVersion int64
}

func (e *ConflictError) Error() string {
	if e.WinnerID != "" {
		return fmt.Sprintf("transaction conflict: %s for operation %v (winning write: transaction %s at version %d)",
			e.Reason, e.Operation, e.WinnerID, e.WinnerVersion)
	}
	return fmt.Sprintf("transaction conflict: %s for operation %v (winning write: non-transactional at version %d)",
		e.Reason, e.Operation, e.WinnerVersion)
}

// ConflictDetector detects conflicts between transaction operations and current model state.
type ConflictDetector struct {
	baseModel    model.Model               // Model snapshot when transaction started
	currentModel model.Model               // Current model state
	operations   []persist.PolicyOperation // Operations to be applied
	winner       *WriteRecord              // The write that changed the model since the snapshot
}

// NewConflictDetector creates a new conflict detector instance.
func NewConflictDetector(baseModel, currentModel model.Model, operations []persist.PolicyOperation, winner *WriteRecord) *ConflictDetector {
	return &ConflictDetector{
		baseModel:    baseModel,
		currentModel: currentModel,
		operations:   operations,
		winner:       winner,
	}
}

// conflict builds a ConflictError annotated with the winning write.
func (cd *ConflictDetector) conflict(op persist.PolicyOperation, reason string) *ConflictError {
	err := &ConflictError{Operation: op, Reason: reason}
	if cd.winner != nil {
		err.WinnerID = cd.winner.TransactionID
		err.WinnerVersion = cd.winner.CommitVersion
	}
	return err
}

// DetectConflicts checks for conflicts between the transaction operations and current model state.
// Returns nil if no conflicts are found, otherwise returns a ConflictError describing the conflict.
func (cd *ConflictDetector) DetectConflicts() error {
	for _, op := range cd.operations {
		var err error
		switch op.Type {
		case persist.OperationAdd:
			// Adding is idempotent: a rule that now exists either already did
			// (no-op) or was committed by another write to the same effect. It
			// cannot produce a mixed state, so no conflict is raised here.
			continue
		case persist.OperationRemove:
			err = cd.detectRemoveConflict(op)

		case persist.OperationUpdate:
			err = cd.detectUpdateConflict(op)
		}

		if err != nil {
			return err
		}
	}
	return nil
}

// detectRemoveConflict checks for conflicts in remove operations.
func (cd *ConflictDetector) detectRemoveConflict(op persist.PolicyOperation) error {
	for _, rule := range op.Rules {
		// Check if policy existed in base model
		baseHasPolicy, err := cd.baseModel.HasPolicy(op.Section, op.PolicyType, rule)
		if err != nil {
			return err
		}
		if !baseHasPolicy {
			continue // Policy didn't exist when transaction started
		}

		// Check if policy still exists in current model
		currentHasPolicy, err := cd.currentModel.HasPolicy(op.Section, op.PolicyType, rule)
		if err != nil {
			return err
		}
		if !currentHasPolicy {
			return cd.conflict(op, "policy has been removed by another transaction")
		}
	}
	return nil
}

// detectUpdateConflict checks for conflicts in update operations.
func (cd *ConflictDetector) detectUpdateConflict(op persist.PolicyOperation) error {
	for i, oldRule := range op.OldRules {
		if i >= len(op.Rules) {
			break
		}
		newRule := op.Rules[i]

		// Check if old policy still exists
		oldExists, err := cd.currentModel.HasPolicy(op.Section, op.PolicyType, oldRule)
		if err != nil {
			return err
		}
		if !oldExists {
			return cd.conflict(op, "policy to be updated no longer exists")
		}

		// Check if new policy already exists
		newExists, err := cd.currentModel.HasPolicy(op.Section, op.PolicyType, newRule)
		if err != nil {
			return err
		}
		if newExists {
			return cd.conflict(op, "target policy already exists")
		}

		// The rule must have existed in the base snapshot as well; otherwise it
		// was inserted by another write and this update would overwrite it.
		baseHasOld, err := cd.baseModel.HasPolicy(op.Section, op.PolicyType, oldRule)
		if err != nil {
			return err
		}
		if !baseHasOld {
			return cd.conflict(op, "policy to be updated did not exist when the transaction started")
		}
	}
	return nil
}
