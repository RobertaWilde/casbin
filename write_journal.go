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
	"sync"
	"time"

	"github.com/casbin/casbin/v3/persist"
)

// WriteStatus describes the outcome of a write attempt.
type WriteStatus string

const (
	// WriteStatusCommitted means the whole write took effect.
	WriteStatusCommitted WriteStatus = "committed"
	// WriteStatusConflict means the write was rejected because another
	// transaction changed the same rules first.
	WriteStatusConflict WriteStatus = "conflict"
	// WriteStatusFailed means the write was rolled back after an error.
	WriteStatusFailed WriteStatus = "failed"
	// WriteStatusRolledBack means the caller explicitly rolled the write back.
	WriteStatusRolledBack WriteStatus = "rolled_back"
)

// defaultJournalCapacity bounds the in-memory journal so it cannot grow
// without limit; the oldest entries are overwritten once it is full.
const defaultJournalCapacity = 128

// WriteRecord is the audit trail entry for a single write attempt.
// It records exactly which transaction produced every state change (or
// attempted change), so a mixed or unexpected permission state can be traced
// back to the concrete write that caused it.
type WriteRecord struct {
	// Sequence is a monotonically increasing write counter. Committed writes
	// get consecutive sequence numbers; rejected attempts keep their own
	// sequence too, so the full ordering is reconstructable.
	Sequence int64
	// TransactionID identifies the transaction that performed the write.
	TransactionID string
	// BaseVersion is the model version the transaction started from.
	BaseVersion int64
	// CommitVersion is the model version produced by the write. It is zero for
	// attempts that did not commit.
	CommitVersion int64
	// Status is the outcome of the write attempt.
	Status WriteStatus
	// Operations are the policy operations carried (or attempted) by the write.
	Operations []persist.PolicyOperation
	// Reason explains a conflict or failure. It is empty for successful writes.
	Reason string
	// Timestamp is when the record was appended.
	Timestamp time.Time
}

// WriteJournal keeps an ordered, bounded audit trail of policy writes.
type WriteJournal struct {
	mu       sync.RWMutex
	records  []WriteRecord
	head     int   // Index of the oldest retained record.
	size     int   // Number of records currently retained.
	sequence int64 // Total number of records ever appended.
	capacity int
}

// NewWriteJournal creates a journal with the default capacity.
func NewWriteJournal() *WriteJournal {
	return &WriteJournal{
		records:  make([]WriteRecord, defaultJournalCapacity),
		capacity: defaultJournalCapacity,
	}
}

// Append stores a record, assigning it the next sequence number and a
// timestamp. The operations slice is copied so later reuse by the caller
// cannot mutate the journal.
func (j *WriteJournal) Append(record WriteRecord) WriteRecord {
	j.mu.Lock()
	defer j.mu.Unlock()

	j.sequence++
	record.Sequence = j.sequence
	record.Timestamp = time.Now()
	if len(record.Operations) > 0 {
		record.Operations = append([]persist.PolicyOperation(nil), record.Operations...)
	}

	if j.size < j.capacity {
		j.records[(j.head+j.size)%j.capacity] = record
		j.size++
	} else {
		// Overwrite the oldest entry and advance the head.
		j.records[j.head] = record
		j.head = (j.head + 1) % j.capacity
	}
	return record
}

// Records returns a copy of the retained records in chronological order.
func (j *WriteJournal) Records() []WriteRecord {
	j.mu.RLock()
	defer j.mu.RUnlock()

	result := make([]WriteRecord, 0, j.size)
	for i := 0; i < j.size; i++ {
		result = append(result, j.records[(j.head+i)%j.capacity])
	}
	return result
}

// LastCommitted returns the most recent committed record, or false if the
// journal holds no committed record.
func (j *WriteJournal) LastCommitted() (WriteRecord, bool) {
	j.mu.RLock()
	defer j.mu.RUnlock()

	for i := j.size - 1; i >= 0; i-- {
		record := j.records[(j.head+i)%j.capacity]
		if record.Status == WriteStatusCommitted {
			return record, true
		}
	}
	return WriteRecord{}, false
}

// LastCommittedAtOrBefore returns the most recent committed record whose
// commit version is not greater than version. It identifies the write that
// published the model version a conflicting transaction observed.
func (j *WriteJournal) LastCommittedAtOrBefore(version int64) (WriteRecord, bool) {
	j.mu.RLock()
	defer j.mu.RUnlock()

	for i := j.size - 1; i >= 0; i-- {
		record := j.records[(j.head+i)%j.capacity]
		if record.Status == WriteStatusCommitted && record.CommitVersion <= version && record.CommitVersion > 0 {
			return record, true
		}
	}
	return WriteRecord{}, false
}

// FindWriters returns every record whose operations touch the given rule in
// the given section and policy type. This pinpoints which writes could have
// produced the current state of a role binding.
func (j *WriteJournal) FindWriters(sec string, ptype string, rule []string) []WriteRecord {
	j.mu.RLock()
	defer j.mu.RUnlock()

	var result []WriteRecord
	for i := 0; i < j.size; i++ {
		record := j.records[(j.head+i)%j.capacity]
		for _, op := range record.Operations {
			if op.Section != sec || op.PolicyType != ptype {
				continue
			}
			if operationTouchesRule(op, rule) {
				result = append(result, record)
				break
			}
		}
	}
	return result
}

// operationTouchesRule reports whether an operation adds, removes or updates
// the given rule.
func operationTouchesRule(op persist.PolicyOperation, rule []string) bool {
	matches := func(candidate []string) bool {
		if len(candidate) != len(rule) {
			return false
		}
		for i := range rule {
			if candidate[i] != rule[i] {
				return false
			}
		}
		return true
	}

	for _, candidate := range op.Rules {
		if matches(candidate) {
			return true
		}
	}
	for _, candidate := range op.OldRules {
		if matches(candidate) {
			return true
		}
	}
	return false
}
