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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/casbin/casbin/v3/model"
	"github.com/casbin/casbin/v3/persist"
	stringadapter "github.com/casbin/casbin/v3/persist/string-adapter"
)

const reloadModelV1 = `
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act && p.obj == "data1"
`

const reloadModelV2 = `
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act && p.obj == "data2"
`

const reloadPolicyV1 = `
p, alice, data1, read
p, root, data2, write
`

const reloadPolicyV2 = `
p, bob, data2, write
p, carol, data1, read
`

func writeReloadFile(t *testing.T, path string, content string) {
	t.Helper()

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

type reloadEnforceable interface {
	Enforce(rvals ...interface{}) (bool, error)
}

func enforceReload(t *testing.T, e reloadEnforceable, sub string, obj string, act string) bool {
	t.Helper()

	result, err := e.Enforce(sub, obj, act)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func assertReloadMixedRequestsDenied(t *testing.T, e reloadEnforceable) {
	t.Helper()

	// These requests are only allowed when the new model is paired with the old
	// policy, or when the old model is paired with the new policy.
	if enforceReload(t, e, "root", "data2", "write") {
		t.Fatal("enforcement observed a new model with the old policy")
	}
	if enforceReload(t, e, "carol", "data1", "read") {
		t.Fatal("enforcement observed an old model with the new policy")
	}
}

func TestAtomicModelPolicyReload(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "model.conf")
	policyPath := filepath.Join(dir, "policy.csv")

	writeReloadFile(t, modelPath, reloadModelV1)
	writeReloadFile(t, policyPath, reloadPolicyV1)

	e, err := NewSyncedEnforcer(modelPath, policyPath)
	if err != nil {
		t.Fatal(err)
	}

	if !enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("initial model and policy were not loaded")
	}
	assertReloadMixedRequestsDenied(t, e)

	stop := make(chan struct{})
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			result, err := e.Enforce("root", "data2", "write")
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			if result {
				select {
				case errCh <- errMixedModelPolicy:
				default:
				}
				return
			}
			result, err = e.Enforce("carol", "data1", "read")
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			if result {
				select {
				case errCh <- errMixedModelPolicy:
				default:
				}
				return
			}
		}
	}()

	for i := 0; i < 40; i++ {
		if i%2 == 0 {
			writeReloadFile(t, modelPath, reloadModelV2)
			writeReloadFile(t, policyPath, reloadPolicyV2)
		} else {
			writeReloadFile(t, modelPath, reloadModelV1)
			writeReloadFile(t, policyPath, reloadPolicyV1)
		}
		if err := e.LoadModelAndPolicy(); err != nil {
			close(stop)
			wg.Wait()
			t.Fatal(err)
		}
		assertReloadMixedRequestsDenied(t, e)
	}

	close(stop)
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}

	if !enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("final model and policy pair was not active")
	}
	assertReloadMixedRequestsDenied(t, e)
}

func TestEnforcerAtomicModelPolicyReload(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "model.conf")
	policyPath := filepath.Join(dir, "policy.csv")

	writeReloadFile(t, modelPath, reloadModelV1)
	writeReloadFile(t, policyPath, reloadPolicyV1)

	e, err := NewEnforcer(modelPath, policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("initial model and policy were not loaded")
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if enforceReload(t, e, "root", "data2", "write") {
				t.Errorf("enforcement observed a new model with the old policy")
				return
			}
			if enforceReload(t, e, "carol", "data1", "read") {
				t.Errorf("enforcement observed an old model with the new policy")
				return
			}
		}
	}()

	for i := 0; i < 40; i++ {
		if i%2 == 0 {
			writeReloadFile(t, modelPath, reloadModelV2)
			writeReloadFile(t, policyPath, reloadPolicyV2)
		} else {
			writeReloadFile(t, modelPath, reloadModelV1)
			writeReloadFile(t, policyPath, reloadPolicyV1)
		}
		if err := e.LoadModelAndPolicy(); err != nil {
			close(stop)
			wg.Wait()
			t.Fatal(err)
		}
		assertReloadMixedRequestsDenied(t, e)
	}

	close(stop)
	wg.Wait()
}

func TestLoadModelReloadsPolicyAsPair(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "model.conf")
	policyPath := filepath.Join(dir, "policy.csv")

	writeReloadFile(t, modelPath, reloadModelV1)
	writeReloadFile(t, policyPath, `
p, alice, data1, read
p, bob, data2, write
`)

	e, err := NewSyncedEnforcer(modelPath, policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("initial model did not accept the data1 rule")
	}
	if enforceReload(t, e, "bob", "data2", "write") {
		t.Fatal("initial model unexpectedly accepted the data2 rule")
	}

	writeReloadFile(t, modelPath, reloadModelV2)
	if err := e.LoadModel(); err != nil {
		t.Fatal(err)
	}

	if !enforceReload(t, e, "bob", "data2", "write") {
		t.Fatal("LoadModel left the policy detached from the new model")
	}
	if enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("LoadModel did not switch to the new model")
	}
	policy, err := e.GetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if len(policy) != 2 {
		t.Fatalf("policy was not reloaded with the model: got %v", policy)
	}
}

type gatedStringAdapter struct {
	*stringadapter.Adapter

	mu      sync.Mutex
	block   bool
	once    sync.Once
	started chan struct{}
	release chan struct{}
}

func newGatedStringAdapter(line string) *gatedStringAdapter {
	return &gatedStringAdapter{Adapter: stringadapter.NewAdapter(line)}
}

func (a *gatedStringAdapter) blockLoad() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.block = true
	a.once = sync.Once{}
	a.started = make(chan struct{})
	a.release = make(chan struct{})
	return a.started
}

func (a *gatedStringAdapter) unblockLoad() {
	a.mu.Lock()
	defer a.mu.Unlock()
	close(a.release)
}

func (a *gatedStringAdapter) LoadPolicy(m model.Model) error {
	a.mu.Lock()
	block := a.block
	started := a.started
	release := a.release
	line := a.Adapter.Line
	a.mu.Unlock()

	if block {
		a.once.Do(func() {
			close(started)
		})
		<-release
	}

	for _, policyLine := range strings.Split(line, "\n") {
		policyLine = strings.TrimSpace(policyLine)
		if policyLine == "" {
			continue
		}
		if err := persist.LoadPolicyLine(policyLine, m); err != nil {
			return err
		}
	}
	return nil
}

func TestLoadPolicyDoesNotWriteBackStaleModel(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "model.conf")
	newModelPath := filepath.Join(dir, "new-model.conf")

	writeReloadFile(t, modelPath, reloadModelV1)
	writeReloadFile(t, newModelPath, reloadModelV2)

	adapter := newGatedStringAdapter(reloadPolicyV1)
	e, err := NewSyncedEnforcer(modelPath, adapter)
	if err != nil {
		t.Fatal(err)
	}

	started := adapter.blockLoad()
	done := make(chan error, 1)
	go func() {
		done <- e.LoadPolicy()
	}()
	<-started

	newModel, err := model.NewModelFromFile(newModelPath)
	if err != nil {
		t.Fatal(err)
	}
	e.SetModel(newModel)
	adapter.unblockLoad()

	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.GetModel()["m"]["m"].Value, `"data2"`) {
		t.Fatal("policy reload wrote the stale model back into the enforcer")
	}
	if !enforceReload(t, e, "root", "data2", "write") {
		t.Fatal("new model and reloaded policy were not installed together")
	}
	if enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("stale model remained active after the policy reload")
	}
}

type reloadTestError string

func (e reloadTestError) Error() string {
	return string(e)
}

const errMixedModelPolicy = reloadTestError("enforcement observed a mixed model/policy pair")

func TestAtomicModelPolicyReloadRollback(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "model.conf")
	policyPath := filepath.Join(dir, "policy.csv")
	newModelPath := filepath.Join(dir, "new-model.conf")

	writeReloadFile(t, modelPath, reloadModelV1)
	writeReloadFile(t, policyPath, reloadPolicyV1)
	writeReloadFile(t, newModelPath, reloadModelV2)

	e, err := NewSyncedEnforcer(modelPath, policyPath)
	if err != nil {
		t.Fatal(err)
	}

	writeReloadFile(t, modelPath, "[request_definition\n")
	if err := e.LoadModel(); err == nil {
		t.Fatal("expected invalid model to fail")
	}
	if !enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("failed model load did not keep the previous pair")
	}
	assertReloadMixedRequestsDenied(t, e)

	if err := e.LoadModelAndPolicyFromFile(newModelPath, filepath.Join(dir, "missing-policy.csv")); err == nil {
		t.Fatal("expected missing policy to fail")
	}
	if !enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("failed policy load did not keep the previous pair")
	}
	assertReloadMixedRequestsDenied(t, e)

	writeReloadFile(t, policyPath, reloadPolicyV2)
	if err := e.LoadModelAndPolicyFromFile(newModelPath, policyPath); err != nil {
		t.Fatal(err)
	}
	if !enforceReload(t, e, "bob", "data2", "write") {
		t.Fatal("successful reload after failures did not activate the new pair")
	}
	assertReloadMixedRequestsDenied(t, e)
}

func TestAtomicPolicyReloadRollbackOnRoleLinkFailure(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "model.conf")
	policyPath := filepath.Join(dir, "policy.csv")

	writeReloadFile(t, modelPath, `
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
`)
	writeReloadFile(t, policyPath, `
p, admin, data1, read
g, alice, admin
`)

	e, err := NewSyncedEnforcer(modelPath, policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("initial policy was not loaded")
	}

	writeReloadFile(t, policyPath, `
p, admin, data1, read
g, alice
`)
	if err := e.LoadPolicy(); err == nil {
		t.Fatal("expected invalid grouping policy to fail")
	}
	if !enforceReload(t, e, "alice", "data1", "read") {
		t.Fatal("failed role link build did not keep the previous pair")
	}
}
