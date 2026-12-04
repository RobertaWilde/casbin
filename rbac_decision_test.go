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
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	cerr "github.com/casbin/casbin/v3/errors"
	"github.com/casbin/casbin/v3/model"
	"github.com/casbin/casbin/v3/util"
)

func newDecisionTestEnforcer(t *testing.T) *Enforcer {
	t.Helper()
	m, err := model.NewModelFromString(`
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
`)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestDenyOverridesAllowRegardlessOfLoadOrder(t *testing.T) {
	for _, denyFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("deny-first=%v", denyFirst), func(t *testing.T) {
			e := newDecisionTestEnforcer(t)
			if _, err := e.AddGroupingPolicy("alice", "role"); err != nil {
				t.Fatal(err)
			}

			allow := []string{"role", "data1", "read", "allow"}
			deny := []string{"role", "data1", "read", "deny"}
			if denyFirst {
				if _, err := e.AddPolicy(deny); err != nil {
					t.Fatal(err)
				}
				if _, err := e.AddPolicy(allow); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := e.AddPolicy(allow); err != nil {
					t.Fatal(err)
				}
				if _, err := e.AddPolicy(deny); err != nil {
					t.Fatal(err)
				}
			}

			allowed, err := e.Enforce("alice", "data1", "read")
			if err != nil {
				t.Fatal(err)
			}
			if allowed {
				t.Fatal("deny must override allow")
			}

			decision, err := e.EnforceDecision("alice", "data1", "read")
			if err != nil {
				t.Fatal(err)
			}
			if decision.Allowed || decision.Effect != "deny" {
				t.Fatalf("unexpected decision: %+v", decision)
			}
			if !reflect.DeepEqual(decision.Rule, deny) {
				t.Fatalf("winning rule = %v, want %v", decision.Rule, deny)
			}
			if !reflect.DeepEqual(decision.RolePath, []string{"alice", "role"}) {
				t.Fatalf("role path = %v", decision.RolePath)
			}
			if !strings.Contains(decision.Reason, "deny") {
				t.Fatalf("reason does not identify deny: %q", decision.Reason)
			}
		})
	}
}

func TestDenyEvidenceIsDeterministic(t *testing.T) {
	enforce := func(reverse bool) Decision {
		t.Helper()
		e := newDecisionTestEnforcer(t)
		if _, err := e.AddGroupingPolicy("alice", "role-a"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.AddGroupingPolicy("alice", "role-b"); err != nil {
			t.Fatal(err)
		}

		ruleA := []string{"role-a", "data1", "read", "deny"}
		ruleB := []string{"role-b", "data1", "read", "deny"}
		if reverse {
			if _, err := e.AddPolicy(ruleB); err != nil {
				t.Fatal(err)
			}
			if _, err := e.AddPolicy(ruleA); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := e.AddPolicy(ruleA); err != nil {
				t.Fatal(err)
			}
			if _, err := e.AddPolicy(ruleB); err != nil {
				t.Fatal(err)
			}
		}

		decision, err := e.EnforceDecision("alice", "data1", "read")
		if err != nil {
			t.Fatal(err)
		}
		return decision
	}

	first := enforce(false)
	second := enforce(true)
	if !reflect.DeepEqual(first.Rule, second.Rule) {
		t.Fatalf("evidence depends on load order: %v vs %v", first.Rule, second.Rule)
	}
	if !reflect.DeepEqual(first.RolePath, second.RolePath) {
		t.Fatalf("role path depends on load order: %v vs %v", first.RolePath, second.RolePath)
	}
}

func TestCyclicInheritanceIsRejectedBeforeEvaluation(t *testing.T) {
	e := newDecisionTestEnforcer(t)
	if _, err := e.AddGroupingPolicy("alice", "role-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AddGroupingPolicy("role-a", "role-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AddGroupingPolicy("role-b", "alice"); err != nil {
		t.Fatal(err)
	}

	_, err := e.Enforce("alice", "data1", "read")
	if err == nil {
		t.Fatal("expected cycle error")
	}
	if !errors.Is(err, cerr.ErrRoleInheritanceCycle) {
		t.Fatalf("error = %v, want ErrRoleInheritanceCycle", err)
	}
	if !strings.Contains(err.Error(), "alice") || !strings.Contains(err.Error(), "role-a") {
		t.Fatalf("cycle error lacks role path: %v", err)
	}
}

func TestCyclicInheritanceWithMatchingFuncIsRejected(t *testing.T) {
	m, err := model.NewModelFromString(`
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act
`)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	if !e.AddNamedMatchingFunc("g", "keyMatch", util.KeyMatch) {
		t.Fatal("failed to add matching function")
	}
	if _, err := e.AddGroupingPolicy("alice", "role-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AddGroupingPolicy("role-a", "role-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AddGroupingPolicy("role-b", "alice"); err != nil {
		t.Fatal(err)
	}

	_, err = e.Enforce("alice", "data*", "read")
	if !errors.Is(err, cerr.ErrRoleInheritanceCycle) {
		t.Fatalf("error = %v, want ErrRoleInheritanceCycle", err)
	}
}

func TestAnonymousRoleInheritance(t *testing.T) {
	e := newDecisionTestEnforcer(t)
	if _, err := e.AddGroupingPolicy("", "anonymous"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AddPolicy("anonymous", "data1", "read", "allow"); err != nil {
		t.Fatal(err)
	}

	allowed, err := e.Enforce("", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Fatal("anonymous role should inherit the allow rule")
	}

	decision, err := e.EnforceDecision("", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decision.RolePath, []string{"", "anonymous"}) {
		t.Fatalf("role path = %v", decision.RolePath)
	}
}

func TestConcurrentPolicyDeletionUsesStableDecisionSnapshot(t *testing.T) {
	e := newDecisionTestEnforcer(t)
	if _, err := e.AddGroupingPolicy("alice", "role"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AddPolicy("role", "data1", "read", "allow"); err != nil {
		t.Fatal(err)
	}

	if allowed, err := e.Enforce("alice", "data1", "read"); err != nil || !allowed {
		t.Fatalf("initial decision: allowed=%v err=%v", allowed, err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2000; j++ {
				if _, err := e.Enforce("alice", "data1", "read"); err != nil {
					errs <- err
					return
				}
			}
		}()
	}

	if _, err := e.RemovePolicy("role", "data1", "read", "allow"); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if allowed, err := e.Enforce("alice", "data1", "read"); err != nil || allowed {
		t.Fatalf("decision after deletion: allowed=%v err=%v", allowed, err)
	}
}

func benchmarkDecisionEnforcer(tb testing.TB, roles int, policiesPerRole int) *Enforcer {
	tb.Helper()
	m, err := model.NewModelFromString(`
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
`)
	if err != nil {
		tb.Fatal(err)
	}
	e, err := NewEnforcer(m)
	if err != nil {
		tb.Fatal(err)
	}

	pRules := make([][]string, 0, roles*policiesPerRole)
	for role := 0; role < roles; role++ {
		for p := 0; p < policiesPerRole; p++ {
			effect := "allow"
			if p == policiesPerRole-1 {
				effect = "deny"
			}
			pRules = append(pRules, []string{
				fmt.Sprintf("role-%d", role),
				fmt.Sprintf("data-%d-%d", role, p),
				"read",
				effect,
			})
		}
	}
	if _, err := e.AddPolicies(pRules); err != nil {
		tb.Fatal(err)
	}

	gRules := make([][]string, 0, roles)
	for role := 0; role < roles; role++ {
		gRules = append(gRules, []string{fmt.Sprintf("user-%d", role), fmt.Sprintf("role-%d", role)})
	}
	if _, err := e.AddGroupingPolicies(gRules); err != nil {
		tb.Fatal(err)
	}
	return e
}

func BenchmarkRBACDecision1000Roles5000Rules(b *testing.B) {
	e := benchmarkDecisionEnforcer(b, 1000, 5)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.Enforce("user-500", "data-500-2", "read"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRBACDecisionP99UnderThreeMilliseconds(t *testing.T) {
	e := benchmarkDecisionEnforcer(t, 1000, 5)

	const samples = 1000
	durations := make([]time.Duration, 0, samples)
	for i := 0; i < samples; i++ {
		start := time.Now()
		if _, err := e.Enforce("user-500", "data-500-2", "read"); err != nil {
			t.Fatal(err)
		}
		durations = append(durations, time.Since(start))
	}

	sort.Slice(durations, func(i, j int) bool {
		return durations[i] < durations[j]
	})
	p99 := durations[(samples*99+99)/100-1]
	t.Logf("1000 roles x 5000 rules: P99 = %s", p99)
	if p99 > 3*time.Millisecond {
		t.Fatalf("P99 = %s, want <= 3ms", p99)
	}
}
