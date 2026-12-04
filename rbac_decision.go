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
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/casbin/casbin/v3/constant"
	"github.com/casbin/casbin/v3/effector"
	Err "github.com/casbin/casbin/v3/errors"
)

const rbacMaxHierarchyLevel = 10

// Decision is the result of an enforcement request together with the policy
// rule and role path that produced it.
type Decision struct {
	Allowed  bool
	Effect   string
	Rule     []string
	RolePath []string
	Reason   string
}

type rbacPlanKey struct {
	rType   string
	pType   string
	eType   string
	matcher string
}

type rbacDecisionMode uint8

const (
	rbacAllowOnly rbacDecisionMode = iota
	rbacDenyOnly
	rbacDenyFirst
)

type rbacEquality struct {
	requestToken int
	policyToken  int
}

type rbacParsedMatcher struct {
	roleName   string
	requestSub string
	policySub  string
	requestDom string
	hasDomain  bool
	equalities []rbacParsedEquality
}

type rbacParsedEquality struct {
	requestToken string
	policyToken  string
}

type rbacMatcherSchema struct {
	roleName   string
	requestSub int
	policySub  int
	requestDom int
	hasDomain  bool
	equalities []rbacEquality
}

type rbacPlan struct {
	version uint64
	usable  bool

	mode rbacDecisionMode

	rules      [][]string
	effects    []effector.Effect
	matcher    rbacMatcherSchema
	roleGraph  *rbacInheritanceGraph
	cycleErr   error
	subjectIdx map[string][]int
}

type rbacInheritanceGraph struct {
	domains map[string]map[string][]string
}

type rbacClosureNode struct {
	role  string
	depth int
	path  []string
}

var (
	rbacCallExpr     = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)$`)
	rbacAnyCallExpr  = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)`)
	rbacEqualityExpr = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)==([A-Za-z_][A-Za-z0-9_]*)$`)
)

// EnforceDecision decides the request and returns the winning rule and role
// inheritance path. It is equivalent to Enforce for the boolean decision.
func (e *Enforcer) EnforceDecision(rvals ...interface{}) (Decision, error) {
	return e.enforceDecision("", rvals...)
}

// EnforceDecisionWithMatcher is EnforceDecision with a custom matcher.
func (e *Enforcer) EnforceDecisionWithMatcher(matcher string, rvals ...interface{}) (Decision, error) {
	return e.enforceDecision(matcher, rvals...)
}

func (e *Enforcer) enforceDecision(matcher string, rvals ...interface{}) (Decision, error) {
	decision := Decision{}
	allowed, err := e.enforce(matcher, nil, &decision, rvals...)
	if err == nil {
		decision.Allowed = allowed
	}
	return decision, err
}

func (e *Enforcer) getRBACPlan(key rbacPlanKey, expString string, rType string, pType string, eType string, pTokens map[string]int, effectExpr string, policyLen int) *rbacPlan {
	version := e.getPolicyVersion()
	if value, ok := e.rbacPlans.Load(key); ok {
		plan := value.(*rbacPlan)
		if plan.version == version {
			return plan
		}
	}

	plan := &rbacPlan{
		version: version,
	}
	rTokens := make(map[string]int, len(e.model["r"][rType].Tokens))
	for i, token := range e.model["r"][rType].Tokens {
		rTokens[token] = i
	}

	schema, mode, ok := e.makeRBACMatcherSchema(expString, rTokens, pTokens, effectExpr)
	if ok {
		plan.usable = true
		plan.mode = mode
		plan.matcher = schema
		plan.roleGraph = newRBACInheritanceGraph(e.model["g"][schema.roleName].Policy, len(e.model["g"][schema.roleName].Tokens))
		if cycle := plan.roleGraph.firstCycle(); cycle != nil {
			plan.cycleErr = fmt.Errorf("%w: %s", Err.ErrRoleInheritanceCycle, strings.Join(cycle, " -> "))
		}
		plan.rules, plan.effects = copyRBACRules(e.model["p"][pType].Policy, pTokens, pType, policyLen)
		plan.subjectIdx = make(map[string][]int, len(plan.rules))
		if len(plan.rules) != policyLen {
			plan.usable = false
		} else {
			for i, rule := range plan.rules {
				subject := rule[schema.policySub]
				plan.subjectIdx[subject] = append(plan.subjectIdx[subject], i)
			}
		}
	} else {
		plan.cycleErr = e.findRBACCycle(expString)
	}

	e.rbacPlans.Store(key, plan)
	return plan
}

func (e *Enforcer) findRBACCycle(expString string) error {
	for _, call := range rbacAnyCallExpr.FindAllStringSubmatch(expString, -1) {
		assertion, ok := e.model["g"][call[1]]
		if !ok || (assertion.RM == nil && assertion.CondRM == nil) {
			continue
		}
		graph := newRBACInheritanceGraph(assertion.Policy, len(assertion.Tokens))
		if cycle := graph.firstCycle(); cycle != nil {
			return fmt.Errorf("%w: %s", Err.ErrRoleInheritanceCycle, strings.Join(cycle, " -> "))
		}
	}
	return nil
}

func (e *Enforcer) makeRBACMatcherSchema(expString string, rTokens map[string]int, pTokens map[string]int, effectExpr string) (rbacMatcherSchema, rbacDecisionMode, bool) {
	schema := rbacMatcherSchema{requestDom: -1}
	if atomic.LoadUint32(&e.rbacFastPathDisabled) != 0 {
		return schema, 0, false
	}
	if _, ok := e.eft.(*effector.DefaultEffector); !ok {
		return schema, 0, false
	}

	var mode rbacDecisionMode
	switch effectExpr {
	case constant.AllowOverrideEffect:
		mode = rbacAllowOnly
	case constant.DenyOverrideEffect:
		mode = rbacDenyOnly
	case constant.AllowAndDenyEffect:
		mode = rbacDenyFirst
	default:
		return schema, 0, false
	}

	parsed, ok := parseRBACMatcher(expString)
	if !ok {
		return schema, 0, false
	}

	roleAssertion, ok := e.model["g"][parsed.roleName]
	if !ok || roleAssertion.RM == nil || roleAssertion.CondRM != nil {
		return schema, 0, false
	}
	if matcher, ok := roleAssertion.RM.(interface{ HasMatchingFunc() bool }); ok && matcher.HasMatchingFunc() {
		return schema, 0, false
	}
	if len(roleAssertion.Tokens) < 2 || len(roleAssertion.Tokens) > 3 {
		return schema, 0, false
	}

	schema.roleName = parsed.roleName
	schema.requestSub, ok = rTokens[parsed.requestSub]
	if !ok {
		return schema, 0, false
	}
	schema.policySub, ok = pTokens[parsed.policySub]
	if !ok {
		return schema, 0, false
	}

	if parsed.hasDomain {
		schema.requestDom, ok = rTokens[parsed.requestDom]
		if !ok {
			return schema, 0, false
		}
		schema.hasDomain = true
		if len(roleAssertion.Tokens) != 3 {
			return schema, 0, false
		}
	} else if len(roleAssertion.Tokens) != 2 {
		return schema, 0, false
	}

	for _, equality := range parsed.equalities {
		rIndex, ok := rTokens[equality.requestToken]
		if !ok {
			return schema, 0, false
		}
		pIndex, ok := pTokens[equality.policyToken]
		if !ok {
			return schema, 0, false
		}
		schema.equalities = append(schema.equalities, rbacEquality{requestToken: rIndex, policyToken: pIndex})
	}

	return schema, mode, true
}

func copyRBACRules(policy [][]string, pTokens map[string]int, pType string, policyLen int) ([][]string, []effector.Effect) {
	rules := make([][]string, 0, policyLen)
	effects := make([]effector.Effect, 0, policyLen)
	eftIndex, hasEft := pTokens[pType+"_eft"]

	for _, rule := range policy {
		if len(rule) != len(pTokens) {
			return nil, nil
		}
		copied := append([]string(nil), rule...)
		rules = append(rules, copied)

		if !hasEft {
			effects = append(effects, effector.Allow)
			continue
		}
		switch rule[eftIndex] {
		case "allow":
			effects = append(effects, effector.Allow)
		case "deny":
			effects = append(effects, effector.Deny)
		default:
			effects = append(effects, effector.Indeterminate)
		}
	}

	return rules, effects
}

func parseRBACMatcher(expString string) (rbacParsedMatcher, bool) {
	schema := rbacParsedMatcher{}
	expr := stripRBACSpaces(expString)
	if strings.Contains(expr, "||") || strings.Contains(expr, "?") {
		return schema, false
	}
	expr = trimRBACOuterParens(expr)

	clauses := strings.Split(expr, "&&")
	foundRoleCall := false
	for _, clause := range clauses {
		clause = trimRBACOuterParens(clause)
		if clause == "" {
			return schema, false
		}

		if call := rbacCallExpr.FindStringSubmatch(clause); call != nil {
			if foundRoleCall || call[1] == "" {
				return schema, false
			}
			name := call[1]
			args := strings.Split(call[2], ",")
			if len(args) < 2 || len(args) > 3 {
				return schema, false
			}
			for _, arg := range args {
				if arg == "" {
					return schema, false
				}
			}

			if !isRBACRequestToken(args[0]) || !isRBACPolicyToken(args[1]) {
				return schema, false
			}
			schema.roleName = name
			schema.requestSub = args[0]
			schema.policySub = args[1]
			if len(args) == 3 {
				if !isRBACRequestToken(args[2]) {
					return schema, false
				}
				schema.hasDomain = true
				schema.requestDom = args[2]
			}
			foundRoleCall = true
			continue
		}

		equality := rbacEqualityExpr.FindStringSubmatch(clause)
		if equality == nil {
			return schema, false
		}
		left, right := equality[1], equality[2]
		switch {
		case isRBACRequestToken(left) && isRBACPolicyToken(right):
			schema.equalities = append(schema.equalities, rbacParsedEquality{requestToken: left, policyToken: right})
		case isRBACPolicyToken(left) && isRBACRequestToken(right):
			schema.equalities = append(schema.equalities, rbacParsedEquality{requestToken: right, policyToken: left})
		default:
			return schema, false
		}
	}

	return schema, foundRoleCall
}

func stripRBACSpaces(s string) string {
	return strings.Join(strings.Fields(s), "")
}

func trimRBACOuterParens(s string) string {
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		depth := 0
		balanced := true
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 && i != len(s)-1 {
					balanced = false
				}
			}
			if depth < 0 {
				balanced = false
				break
			}
		}
		if !balanced || depth != 0 {
			break
		}
		s = s[1 : len(s)-1]
	}
	return s
}

func isRBACRequestToken(token string) bool {
	return strings.HasPrefix(token, "r_") || (strings.HasPrefix(token, "r") && strings.Contains(token, "_"))
}

func isRBACPolicyToken(token string) bool {
	return strings.HasPrefix(token, "p_") || (strings.HasPrefix(token, "p") && strings.Contains(token, "_"))
}

func newRBACInheritanceGraph(policies [][]string, roleTokens int) *rbacInheritanceGraph {
	graph := &rbacInheritanceGraph{domains: make(map[string]map[string][]string)}
	if roleTokens < 2 {
		return graph
	}

	for _, rule := range policies {
		if len(rule) < roleTokens {
			continue
		}
		domain := ""
		if roleTokens >= 3 {
			domain = rule[2]
		}
		nodes := graph.domains[domain]
		if nodes == nil {
			nodes = make(map[string][]string)
			graph.domains[domain] = nodes
		}
		nodes[rule[0]] = appendUniqueRBAC(nodes[rule[0]], rule[1])
		if _, ok := nodes[rule[1]]; !ok {
			nodes[rule[1]] = nil
		}
	}

	for _, nodes := range graph.domains {
		for role := range nodes {
			sort.Strings(nodes[role])
		}
	}
	return graph
}

func appendUniqueRBAC(values []string, value string) []string {
	for _, current := range values {
		if current == value {
			return values
		}
	}
	return append(values, value)
}

func (g *rbacInheritanceGraph) firstCycle() []string {
	domains := make([]string, 0, len(g.domains))
	for domain := range g.domains {
		domains = append(domains, domain)
	}
	sort.Strings(domains)

	for _, domain := range domains {
		nodes := g.domains[domain]
		roles := make([]string, 0, len(nodes))
		for role := range nodes {
			roles = append(roles, role)
		}
		sort.Strings(roles)

		colors := make(map[string]uint8, len(roles))
		parents := make(map[string]string)
		for _, root := range roles {
			if colors[root] == 2 {
				continue
			}
			colors[root] = 1
			stack := []string{root}
			next := make(map[string]int)

			for len(stack) != 0 {
				role := stack[len(stack)-1]
				neighbors := nodes[role]
				if next[role] >= len(neighbors) {
					colors[role] = 2
					stack = stack[:len(stack)-1]
					continue
				}

				parent := neighbors[next[role]]
				next[role]++
				switch colors[parent] {
				case 0:
					colors[parent] = 1
					parents[parent] = role
					stack = append(stack, parent)
				case 1:
					path := []string{parent}
					for current := role; current != parent; current = parents[current] {
						path = append(path, current)
					}
					path = append(path, parent)
					for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
						path[i], path[j] = path[j], path[i]
					}
					if domain != "" {
						path = append([]string{fmt.Sprintf("[domain %s]", domain)}, path...)
					}
					return path
				}
			}
		}
	}
	return nil
}

func (g *rbacInheritanceGraph) expand(subject string, domain string) ([]string, map[string][]string) {
	roles := make([]string, 0, 8)
	paths := make(map[string][]string, 8)
	queue := []rbacClosureNode{{role: subject, path: []string{subject}}}
	visited := map[string]bool{subject: true}

	for head := 0; head < len(queue); head++ {
		node := queue[head]
		roles = append(roles, node.role)
		paths[node.role] = node.path
		if node.depth >= rbacMaxHierarchyLevel {
			continue
		}

		for _, parent := range g.domains[domain][node.role] {
			if visited[parent] {
				continue
			}
			visited[parent] = true
			path := append([]string(nil), node.path...)
			path = append(path, parent)
			queue = append(queue, rbacClosureNode{role: parent, depth: node.depth + 1, path: path})
		}
	}

	sort.Strings(roles)
	return roles, paths
}

func (p *rbacPlan) directCompatible(rvals []interface{}) bool {
	if p.matcher.requestSub >= len(rvals) {
		return false
	}
	if _, ok := rvals[p.matcher.requestSub].(string); !ok {
		return false
	}
	if p.matcher.hasDomain {
		if p.matcher.requestDom >= len(rvals) {
			return false
		}
		if _, ok := rvals[p.matcher.requestDom].(string); !ok {
			return false
		}
	}
	for _, equality := range p.matcher.equalities {
		if equality.requestToken >= len(rvals) {
			return false
		}
		if _, ok := rvals[equality.requestToken].(string); !ok {
			return false
		}
	}
	return true
}

func (p *rbacPlan) decide(rvals []interface{}, domain string) (Decision, int) {
	roles, paths := p.roleGraph.expand(rvals[p.matcher.requestSub].(string), domain)
	candidates := p.candidates(roles)

	switch p.mode {
	case rbacDenyFirst:
		for _, index := range candidates {
			if p.effects[index] != effector.Deny || !p.ruleMatches(rvals, p.rules[index]) {
				continue
			}
			return p.decisionFor(index, effector.Deny, paths), index
		}
		for _, index := range candidates {
			if p.effects[index] != effector.Allow || !p.ruleMatches(rvals, p.rules[index]) {
				continue
			}
			return p.decisionFor(index, effector.Allow, paths), index
		}
		return noRBACRuleDecision(false), -1

	case rbacDenyOnly:
		for _, index := range candidates {
			if p.effects[index] != effector.Deny || !p.ruleMatches(rvals, p.rules[index]) {
				continue
			}
			return p.decisionFor(index, effector.Deny, paths), index
		}
		return Decision{
			Allowed: true,
			Effect:  "allow",
			Reason:  "no matching deny rule",
		}, -1

	default:
		for _, index := range candidates {
			if p.effects[index] != effector.Allow || !p.ruleMatches(rvals, p.rules[index]) {
				continue
			}
			return p.decisionFor(index, effector.Allow, paths), index
		}
		return noRBACRuleDecision(false), -1
	}
}

func (p *rbacPlan) candidates(roles []string) []int {
	var candidates []int
	for _, role := range roles {
		candidates = append(candidates, p.subjectIdx[role]...)
	}
	if len(candidates) < 2 {
		return candidates
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		left, right := candidates[i], candidates[j]
		if p.mode == rbacDenyFirst {
			leftCategory, rightCategory := p.effectCategory(left), p.effectCategory(right)
			if leftCategory != rightCategory {
				return leftCategory < rightCategory
			}
		}
		if comparison := compareRBACRules(p.rules[left], p.rules[right]); comparison != 0 {
			return comparison < 0
		}
		return left < right
	})
	return candidates
}

func compareRBACRules(left []string, right []string) int {
	for i := 0; i < len(left) && i < len(right); i++ {
		if left[i] < right[i] {
			return -1
		}
		if left[i] > right[i] {
			return 1
		}
	}
	switch {
	case len(left) < len(right):
		return -1
	case len(left) > len(right):
		return 1
	default:
		return 0
	}
}

func (p *rbacPlan) effectCategory(index int) int {
	switch p.effects[index] {
	case effector.Deny:
		return 0
	case effector.Allow:
		return 1
	default:
		return 2
	}
}

func (p *rbacPlan) ruleMatches(rvals []interface{}, rule []string) bool {
	for _, equality := range p.matcher.equalities {
		if rvals[equality.requestToken].(string) != rule[equality.policyToken] {
			return false
		}
	}
	return true
}

func (p *rbacPlan) decisionFor(index int, effect effector.Effect, paths map[string][]string) Decision {
	role := p.rules[index][p.matcher.policySub]
	path := append([]string(nil), paths[role]...)
	effectName := "indeterminate"
	switch effect {
	case effector.Allow:
		effectName = "allow"
	case effector.Deny:
		effectName = "deny"
	}

	reason := fmt.Sprintf("%s rule matched", effectName)
	if len(path) > 1 {
		reason = fmt.Sprintf("%s rule matched via role inheritance: %s", effectName, strings.Join(path, " -> "))
	}
	return Decision{
		Allowed:  effect == effector.Allow,
		Effect:   effectName,
		Rule:     append([]string(nil), p.rules[index]...),
		RolePath: path,
		Reason:   reason,
	}
}

func noRBACRuleDecision(allowed bool) Decision {
	return Decision{
		Allowed: allowed,
		Effect:  "deny",
		Reason:  "no matching policy rule",
	}
}

func rbacEffectName(effect effector.Effect) string {
	switch effect {
	case effector.Allow:
		return "allow"
	case effector.Deny:
		return "deny"
	default:
		return "indeterminate"
	}
}
