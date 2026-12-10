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
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/casbin/casbin/v3/model"
	"github.com/casbin/casbin/v3/persist"
)

// errWriteRejected marks a write that the transaction itself refused to buffer
// because its precondition (the old binding still being present) was gone.
var errWriteRejected = errors.New("write rejected: precondition no longer satisfied")

// failingTransactionalAdapter wraps the mock adapter and can be made to fail
// database writes or the final commit, so rollback paths can be exercised.
type failingTransactionalAdapter struct {
	*MockTransactionalAdapter
	failWrites bool
	failCommit bool
	mu         sync.Mutex
}

type failingTransactionContext struct {
	adapter *failingTransactionalAdapter
	done    bool
}

func (a *failingTransactionalAdapter) BeginTransaction(ctx context.Context) (persist.TransactionContext, error) {
	return &failingTransactionContext{adapter: a}, nil
}

func (a *failingTransactionalAdapter) AddPolicies(sec string, ptype string, rules [][]string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failWrites {
		return errors.New("injected database write failure")
	}
	return nil
}

func (a *failingTransactionalAdapter) AddPolicy(sec string, ptype string, rule []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failWrites {
		return errors.New("injected database write failure")
	}
	return nil
}

func (tx *failingTransactionContext) Commit() error {
	tx.adapter.mu.Lock()
	defer tx.adapter.mu.Unlock()
	if tx.adapter.failCommit {
		return errors.New("injected database commit failure")
	}
	if tx.done {
		return errors.New("transaction already finished")
	}
	tx.done = true
	return nil
}

func (tx *failingTransactionContext) Rollback() error {
	tx.adapter.mu.Lock()
	defer tx.adapter.mu.Unlock()
	if tx.done {
		return errors.New("transaction already finished")
	}
	tx.done = true
	return nil
}

func (tx *failingTransactionContext) GetAdapter() persist.Adapter {
	return tx.adapter
}

func newConcurrencyEnforcer(t *testing.T) *TransactionalEnforcer {
	t.Helper()
	adapter := &failingTransactionalAdapter{MockTransactionalAdapter: NewMockTransactionalAdapter()}
	e, err := NewTransactionalEnforcer("examples/rbac_model.conf", adapter)
	if err != nil {
		t.Fatalf("Failed to create transactional enforcer: %v", err)
	}
	adapter.Enforcer = e.Enforcer

	// Shared baseline: alice is bound to role "admin".
	if ok, err := e.AddGroupingPolicy("alice", "admin"); !ok || err != nil {
		t.Fatalf("Failed to seed role binding: %v", err)
	}
	return e
}

// TestConcurrentRoleBindingAllOrNothing reproduces two administrators changing
// the same role binding at once. Exactly one transaction must win; the loser
// must be rejected wholesale instead of producing a mixed permission state.
func TestConcurrentRoleBindingAllOrNothing(t *testing.T) {
	e := newConcurrencyEnforcer(t)
	ctx := context.Background()

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]error, 2)

	// rebind moves alice from admin to the given role. A false result while
	// buffering means the old binding was already taken by the other admin,
	// which is itself an all-or-nothing rejection of this write.
	rebind := func(targetRole string, idx int) {
		defer wg.Done()
		<-start
		results[idx] = e.WithTransaction(ctx, func(tx *Transaction) error {
			ok, err := tx.UpdateGroupingPolicy(
				[]string{"alice", "admin"},
				[]string{"alice", targetRole},
			)
			if err != nil {
				return err
			}
			if !ok {
				return errWriteRejected
			}
			return nil
		})
	}

	// Admin A moves alice from admin to auditor.
	wg.Add(1)
	go rebind("auditor", 0)

	// Admin B moves alice from admin to operator.
	wg.Add(1)
	go rebind("operator", 1)

	close(start)
	wg.Wait()

	committed, conflicted := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			committed++
		case errors.Is(err, errWriteRejected) || errors.As(err, new(*ConflictError)):
			conflicted++
		default:
			t.Fatalf("Unexpected error: %v", err)
		}
	}

	if committed != 1 || conflicted != 1 {
		t.Fatalf("Expected exactly one commit and one conflict, got %d commits, %d conflicts (%v)", committed, conflicted, results)
	}

	// The final state must be exactly one of the two intended end states, never
	// a mix: alice keeps a single binding to either auditor or operator.
	admin, _ := e.HasGroupingPolicy("alice", "admin")
	auditor, _ := e.HasGroupingPolicy("alice", "auditor")
	operator, _ := e.HasGroupingPolicy("alice", "operator")
	if admin {
		t.Fatal("The old admin binding must not survive alongside a committed rebind")
	}
	if auditor == operator {
		t.Fatalf("Exactly one new binding must be present, got auditor=%v operator=%v", auditor, operator)
	}

	bindings, _ := e.GetFilteredGroupingPolicy(0, "alice")
	if len(bindings) != 1 {
		t.Fatalf("Alice must have exactly one role binding, got %v", bindings)
	}
}

// TestConcurrentWritesNoDataRace hammers the enforcer with mixed transactional
// and direct writes. It mainly pays off under the -race detector.
func TestConcurrentWritesNoDataRace(t *testing.T) {
	e := newConcurrencyEnforcer(t)
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			user := "user" + string(rune('A'+i%5))
			role := "role" + string(rune('A'+i%3))
			_ = e.WithTransaction(ctx, func(tx *Transaction) error {
				_, _ = tx.AddGroupingPolicy(user, role)
				_, _ = tx.RemoveGroupingPolicy(user, role)
				return nil
			})
		}(i)

		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			user := "direct" + string(rune('A'+i%5))
			role := "role" + string(rune('A'+i%3))
			_, _ = e.AddGroupingPolicy(user, role)
			_, _ = e.RemoveGroupingPolicy(user, role)
		}(i)

		wg.Add(1)
		go func() {
			defer wg.Done()
			e.ReadLock()
			_, _ = e.HasGroupingPolicy("alice", "admin")
			e.ReadUnlock()
		}()
	}
	wg.Wait()
}

// TestFailedCommitRestoresPriorState makes sure a database failure rolls the
// whole write back: the in-memory model must be byte-for-byte the pre-write
// state, with no half-applied rules.
func TestFailedCommitRestoresPriorState(t *testing.T) {
	e := newConcurrencyEnforcer(t)
	ctx := context.Background()

	before := e.GetModel().Copy()
	adapter := e.GetAdapter().(*failingTransactionalAdapter)

	adapter.failWrites = true
	err := e.WithTransaction(ctx, func(tx *Transaction) error {
		_, addErr := tx.AddGroupingPolicy("bob", "operator")
		return addErr
	})
	if err == nil {
		t.Fatal("The injected database failure must surface as an error")
	}
	adapter.failWrites = false

	// The original binding is untouched and the failed rule never appears.
	if ok, _ := e.HasGroupingPolicy("alice", "admin"); !ok {
		t.Fatal("The pre-existing role binding must survive a failed commit")
	}
	if ok, _ := e.HasGroupingPolicy("bob", "operator"); ok {
		t.Fatal("Rules from a failed transaction must never become visible")
	}

	after := e.GetModel()
	if !modelsEqual(before, after) {
		t.Fatal("The model must be restored to its exact pre-transaction state")
	}

	// A later healthy transaction must still work, proving no lock or state leaked.
	if err := e.WithTransaction(ctx, func(tx *Transaction) error {
		_, addErr := tx.AddGroupingPolicy("carol", "auditor")
		return addErr
	}); err != nil {
		t.Fatalf("A transaction after a rollback should succeed: %v", err)
	}
	if ok, _ := e.HasGroupingPolicy("carol", "auditor"); !ok {
		t.Fatal("The post-rollback transaction should take effect")
	}
}

// TestFailedDatabaseCommitLeavesModelUntouched covers the case where the
// adapter rejects the final commit itself rather than an individual write.
func TestFailedDatabaseCommitLeavesModelUntouched(t *testing.T) {
	e := newConcurrencyEnforcer(t)
	ctx := context.Background()

	before := e.GetModel().Copy()
	adapter := e.GetAdapter().(*failingTransactionalAdapter)
	adapter.failCommit = true

	err := e.WithTransaction(ctx, func(tx *Transaction) error {
		_, addErr := tx.AddGroupingPolicy("bob", "operator")
		return addErr
	})
	if err == nil {
		t.Fatal("The injected commit failure must surface as an error")
	}

	if ok, _ := e.HasGroupingPolicy("bob", "operator"); ok {
		t.Fatal("Nothing from a rejected database commit may be visible in the model")
	}
	if !modelsEqual(before, e.GetModel()) {
		t.Fatal("A rejected database commit must leave the model untouched")
	}
}

// TestJournalIdentifiesWinningWrite verifies that the audit trail pinpoints the
// exact transaction which produced the current state of a role binding,
// including the rejected competing write.
func TestJournalIdentifiesWinningWrite(t *testing.T) {
	e := newConcurrencyEnforcer(t)
	ctx := context.Background()

	txA, err := e.BeginTransaction(ctx)
	if err != nil {
		t.Fatal(err)
	}
	txB, err := e.BeginTransaction(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := txA.UpdateGroupingPolicy(
		[]string{"alice", "admin"}, []string{"alice", "auditor"}); err != nil {
		t.Fatal(err)
	}
	if _, err := txB.UpdateGroupingPolicy(
		[]string{"alice", "admin"}, []string{"alice", "operator"}); err != nil {
		t.Fatal(err)
	}

	if err := txA.Commit(); err != nil {
		t.Fatalf("First commit should win: %v", err)
	}
	conflictErr := txB.Commit()
	var conflict *ConflictError
	if !errors.As(conflictErr, &conflict) {
		t.Fatalf("Second commit must return a ConflictError, got %v", conflictErr)
	}

	// The conflict names the winning transaction and version.
	if conflict.WinnerID != txA.id {
		t.Fatalf("WinnerID = %q, want %q", conflict.WinnerID, txA.id)
	}
	if conflict.WinnerVersion == 0 {
		t.Fatal("The winning version must be recorded on the conflict")
	}

	journal := e.Journal()
	writers := journal.FindWriters("g", "g", []string{"alice", "admin"})
	if len(writers) < 2 {
		t.Fatalf("Expected both the winning and losing writes in the journal, got %d", len(writers))
	}

	var sawWinner, sawConflict bool
	for _, record := range writers {
		if record.TransactionID == txA.id && record.Status == WriteStatusCommitted {
			sawWinner = true
		}
		if record.TransactionID == txB.id && record.Status == WriteStatusConflict {
			sawConflict = true
			if record.Reason == "" {
				t.Fatal("The conflict record should explain why the write was rejected")
			}
		}
	}
	if !sawWinner || !sawConflict {
		t.Fatalf("Journal must identify both writes, winner=%v conflict=%v", sawWinner, sawConflict)
	}

	last, ok := journal.LastCommitted()
	if !ok || last.TransactionID != txA.id {
		t.Fatalf("LastCommitted must point at the winning transaction, got %+v", last)
	}
}

// TestConcurrentRebindUsingRemoveAndAdd covers the common implementation of a
// role rebind as "remove old binding, add new binding". Two administrators doing
// this concurrently must not interleave into a mixed set of bindings.
func TestConcurrentRebindUsingRemoveAndAdd(t *testing.T) {
	e := newConcurrencyEnforcer(t)
	ctx := context.Background()

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]error, 2)

	rebind := func(targetRole string, idx int) {
		defer wg.Done()
		<-start
		results[idx] = e.WithTransaction(ctx, func(tx *Transaction) error {
			if ok, err := tx.RemoveGroupingPolicy("alice", "admin"); err != nil {
				return err
			} else if !ok {
				return errWriteRejected
			}
			_, err := tx.AddGroupingPolicy("alice", targetRole)
			return err
		})
	}

	wg.Add(2)
	go rebind("auditor", 0)
	go rebind("operator", 1)
	close(start)
	wg.Wait()

	committed, conflicted := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			committed++
		case errors.Is(err, errWriteRejected) || errors.As(err, new(*ConflictError)):
			conflicted++
		default:
			t.Fatalf("Unexpected error: %v", err)
		}
	}
	if committed != 1 || conflicted != 1 {
		t.Fatalf("Expected one commit and one conflict, got %d/%d (%v)", committed, conflicted, results)
	}

	bindings, _ := e.GetFilteredGroupingPolicy(0, "alice")
	if len(bindings) != 1 {
		t.Fatalf("A rebind must leave exactly one binding, got %v", bindings)
	}
	if bindings[0][1] != "auditor" && bindings[0][1] != "operator" {
		t.Fatalf("The surviving binding must be one of the intended targets, got %v", bindings)
	}
}

// TestDirectWriteBumpsVersionAndJournal ensures a non-transactional management
// API write also participates in optimistic versioning and the audit journal,
// so an open transaction cannot be silently invalidated by it.
func TestDirectWriteBumpsVersionAndJournal(t *testing.T) {
	e := newConcurrencyEnforcer(t)
	ctx := context.Background()

	tx, err := e.BeginTransaction(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.RemoveGroupingPolicy("alice", "admin"); err != nil {
		t.Fatal(err)
	}

	// A direct write on the same rule commits while the transaction is open.
	if _, err := e.RemoveGroupingPolicy("alice", "admin"); err != nil {
		t.Fatal(err)
	}

	err = tx.Commit()
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("The transaction must conflict with the direct write, got %v", err)
	}
	if conflict.WinnerID != "" {
		t.Fatalf("A non-transactional winner should have an empty transaction ID, got %q", conflict.WinnerID)
	}

	records := e.Journal().Records()
	var sawDirect bool
	for _, record := range records {
		if record.TransactionID == "" && record.Status == WriteStatusCommitted {
			sawDirect = true
			if record.CommitVersion == 0 {
				t.Fatal("The direct write must carry a commit version")
			}
		}
	}
	if !sawDirect {
		t.Fatal("The direct write must be present in the journal")
	}

	// The direct write must be locatable by the affected rule, even though it
	// did not run inside a transaction.
	writers := e.Journal().FindWriters("g", "g", []string{"alice", "admin"})
	var foundDirect bool
	for _, record := range writers {
		if record.TransactionID == "" {
			foundDirect = true
		}
	}
	if !foundDirect {
		t.Fatal("FindWriters must surface the non-transactional write touching the rule")
	}
}

// TestReadLockGivesConsistentView verifies that readers holding the read lock
// never observe a half-published model while a commit is in progress.
func TestReadLockGivesConsistentView(t *testing.T) {
	e := newConcurrencyEnforcer(t)
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			role := "role" + string(rune('A'+i%4))
			_ = e.WithTransaction(ctx, func(tx *Transaction) error {
				_, _ = tx.AddGroupingPolicy("reader", role)
				return nil
			})
		}(i)

		wg.Add(1)
		go func() {
			defer wg.Done()
			e.ReadLock()
			bindings, _ := e.GetFilteredGroupingPolicy(0, "reader")
			// Every observed binding must be a complete, well-formed rule.
			for _, binding := range bindings {
				if len(binding) != 2 || binding[0] != "reader" {
					t.Errorf("Observed a malformed binding under the read lock: %v", binding)
				}
			}
			e.ReadUnlock()
		}()
	}
	wg.Wait()
}

// modelsEqual compares the grouping and policy rules held by two models.
func modelsEqual(want, got model.Model) bool {
	for sec, assertions := range want {
		gotAssertions, ok := got[sec]
		if !ok {
			return false
		}
		for ptype, ast := range assertions {
			gotAst, ok := gotAssertions[ptype]
			if !ok || len(gotAst.Policy) != len(ast.Policy) {
				return false
			}
			wantSet := ruleSet(ast.Policy)
			for _, rule := range gotAst.Policy {
				if !wantSet[joinRule(rule)] {
					return false
				}
			}
		}
	}
	return true
}

func ruleSet(rules [][]string) map[string]bool {
	set := make(map[string]bool, len(rules))
	for _, rule := range rules {
		set[joinRule(rule)] = true
	}
	return set
}

func joinRule(rule []string) string {
	result := ""
	for i, field := range rule {
		if i > 0 {
			result += "|"
		}
		result += field
	}
	return result
}

// TestWriteJournalEvictsOldestRecords checks the bounded ring buffer keeps the
// most recent writes and preserves their chronological order.
func TestWriteJournalEvictsOldestRecords(t *testing.T) {
	journal := NewWriteJournal()
	for version := int64(1); version <= 200; version++ {
		journal.Append(WriteRecord{
			TransactionID: "tx",
			CommitVersion: version,
			Status:        WriteStatusCommitted,
		})
	}

	records := journal.Records()
	if len(records) != defaultJournalCapacity {
		t.Fatalf("Retained %d records, want %d", len(records), defaultJournalCapacity)
	}
	wantFirst := int64(200 - defaultJournalCapacity + 1)
	if records[0].CommitVersion != wantFirst || records[len(records)-1].CommitVersion != 200 {
		t.Fatalf("Ring window = %d..%d, want %d..200",
			records[0].CommitVersion, records[len(records)-1].CommitVersion, wantFirst)
	}

	last, ok := journal.LastCommitted()
	if !ok || last.CommitVersion != 200 {
		t.Fatalf("LastCommitted = %+v, want version 200", last)
	}
}
