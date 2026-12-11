package casbin

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/casbin/casbin/v3/detector"
	"github.com/casbin/casbin/v3/model"
)

// ErrHotReloadNoPreviousSnapshot is returned when rollback is requested before
// any previous published snapshot has been retained.
var ErrHotReloadNoPreviousSnapshot = errors.New("hot reload: no previous snapshot is retained")

// PolicySnapshot is an immutable, fully prepared policy version. A request
// that obtains a snapshot keeps using that same model, policy and role links
// until the decision is returned, even if another goroutine publishes a newer
// snapshot while the request is running.
type PolicySnapshot struct {
	version  uint64
	enforcer *Enforcer
}

// Version returns the monotonically increasing publication version.
func (s *PolicySnapshot) Version() uint64 {
	return s.version
}

// Enforcer returns the prepared Casbin enforcer backing this snapshot.
//
// The returned enforcer is shared by all readers of the snapshot. Its policy
// state must not be mutated after publication; use HotReloadEnforcer.Update
// or HotReloadEnforcer.UpdatePolicy to create a new snapshot.
func (s *PolicySnapshot) Enforcer() *Enforcer {
	return s.enforcer
}

// Enforce evaluates the request against this exact snapshot.
func (s *PolicySnapshot) Enforce(rvals ...interface{}) (bool, error) {
	return s.enforcer.Enforce(rvals...)
}

// EnforceWithMatcher evaluates the request with a matcher against this exact snapshot.
func (s *PolicySnapshot) EnforceWithMatcher(matcher string, rvals ...interface{}) (bool, error) {
	return s.enforcer.EnforceWithMatcher(matcher, rvals...)
}

// EnforceEx evaluates the request and returns the matched rule from this snapshot.
func (s *PolicySnapshot) EnforceEx(rvals ...interface{}) (bool, []string, error) {
	return s.enforcer.EnforceEx(rvals...)
}

// EnforceExWithMatcher evaluates a custom matcher and returns the matched rule.
func (s *PolicySnapshot) EnforceExWithMatcher(matcher string, rvals ...interface{}) (bool, []string, error) {
	return s.enforcer.EnforceExWithMatcher(matcher, rvals...)
}

// BatchEnforce evaluates a batch of requests against this exact snapshot.
func (s *PolicySnapshot) BatchEnforce(requests [][]interface{}) ([]bool, error) {
	return s.enforcer.BatchEnforce(requests)
}

// SnapshotBuilder builds the next prepared enforcer from the current snapshot.
// The returned enforcer is published only if the builder and all preparation
// checks succeed.
type SnapshotBuilder func(previous *PolicySnapshot, nextVersion uint64) (*Enforcer, error)

// HotReloadOption configures a HotReloadEnforcer.
type HotReloadOption func(*HotReloadEnforcer)

// WithHotReloadHistoryLimit sets how many previous snapshots are retained for
// rollback. A non-positive value disables history retention. The default is 8.
func WithHotReloadHistoryLimit(limit int) HotReloadOption {
	return func(h *HotReloadEnforcer) {
		h.historyLimit = limit
	}
}

// WithHotReloadBuilder sets the builder used by Reload.
func WithHotReloadBuilder(builder SnapshotBuilder) HotReloadOption {
	return func(h *HotReloadEnforcer) {
		h.builder = builder
	}
}

// HotReloadEnforcer serves decisions from atomically published policy
// snapshots. Readers never take an update lock and never observe a partially
// prepared policy; updates are serialized and failed candidates are discarded.
type HotReloadEnforcer struct {
	current      atomic.Value // *PolicySnapshot
	updateMu     sync.Mutex
	builder      SnapshotBuilder
	history      []*PolicySnapshot
	historyLimit int
	nextVersion  uint64
}

// NewHotReloadEnforcer creates a snapshot manager around an already initialized
// enforcer. The initial enforcer is treated as version 1 and must not be
// mutated directly after this call.
func NewHotReloadEnforcer(initial *Enforcer, options ...HotReloadOption) (*HotReloadEnforcer, error) {
	if initial == nil {
		return nil, errors.New("hot reload: initial enforcer is nil")
	}

	h := &HotReloadEnforcer{
		historyLimit: 8,
		nextVersion:  1,
	}
	for _, option := range options {
		option(h)
	}
	if h.historyLimit < 0 {
		return nil, errors.New("hot reload: history limit must not be negative")
	}

	h.current.Store(&PolicySnapshot{version: 1, enforcer: initial})
	return h, nil
}

// NewHotReloadEnforcerFromParams creates an enforcer with NewEnforcer and uses
// the same constructor parameters to build each Reload candidate.
func NewHotReloadEnforcerFromParams(params ...interface{}) (*HotReloadEnforcer, error) {
	initial, err := NewEnforcer(params...)
	if err != nil {
		return nil, err
	}

	h, err := NewHotReloadEnforcer(initial)
	if err != nil {
		return nil, err
	}
	h.builder = func(_ *PolicySnapshot, _ uint64) (*Enforcer, error) {
		return NewEnforcer(params...)
	}
	return h, nil
}

// Current returns the active snapshot.
func (h *HotReloadEnforcer) Current() *PolicySnapshot {
	return h.current.Load().(*PolicySnapshot)
}

// CurrentVersion returns the active snapshot version.
func (h *HotReloadEnforcer) CurrentVersion() uint64 {
	return h.Current().Version()
}

// Enforce decides a request using the active snapshot at call entry.
func (h *HotReloadEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	return h.Current().Enforce(rvals...)
}

// EnforceWithMatcher decides a custom-matcher request using one active snapshot.
func (h *HotReloadEnforcer) EnforceWithMatcher(matcher string, rvals ...interface{}) (bool, error) {
	return h.Current().EnforceWithMatcher(matcher, rvals...)
}

// EnforceEx returns the decision and matched rule from one active snapshot.
func (h *HotReloadEnforcer) EnforceEx(rvals ...interface{}) (bool, []string, error) {
	return h.Current().EnforceEx(rvals...)
}

// EnforceExWithMatcher returns the decision and matched rule for a custom matcher.
func (h *HotReloadEnforcer) EnforceExWithMatcher(matcher string, rvals ...interface{}) (bool, []string, error) {
	return h.Current().EnforceExWithMatcher(matcher, rvals...)
}

// BatchEnforce evaluates all requests against the same active snapshot.
func (h *HotReloadEnforcer) BatchEnforce(requests [][]interface{}) ([]bool, error) {
	return h.Current().BatchEnforce(requests)
}

// Update builds and publishes a new snapshot. The builder runs outside the
// read path but is serialized with other updates. If it returns an error, the
// current snapshot and retained history are unchanged.
func (h *HotReloadEnforcer) Update(builder SnapshotBuilder) (*PolicySnapshot, error) {
	if builder == nil {
		return nil, errors.New("hot reload: snapshot builder is nil")
	}

	h.updateMu.Lock()
	defer h.updateMu.Unlock()

	previous := h.Current()
	h.nextVersion++
	version := h.nextVersion
	candidate, err := builder(previous, version)
	if err != nil {
		return nil, err
	}
	if candidate == nil {
		return nil, errors.New("hot reload: snapshot builder returned a nil enforcer")
	}

	next := &PolicySnapshot{version: version, enforcer: candidate}
	h.publishLocked(previous, next)
	return next, nil
}

// Publish prepares and atomically publishes an externally built enforcer.
func (h *HotReloadEnforcer) Publish(candidate *Enforcer) (*PolicySnapshot, error) {
	if candidate == nil {
		return nil, errors.New("hot reload: candidate enforcer is nil")
	}
	if err := preparePolicySnapshot(candidate); err != nil {
		return nil, err
	}
	return h.Update(func(_ *PolicySnapshot, _ uint64) (*Enforcer, error) {
		return candidate, nil
	})
}

// Reload builds a candidate with the configured builder.
func (h *HotReloadEnforcer) Reload() (*PolicySnapshot, error) {
	if h.builder == nil {
		return nil, errors.New("hot reload: no reload builder is configured; use Update or Publish")
	}
	return h.Update(h.builder)
}

// UpdatePolicy clones the active snapshot, applies mutate to the candidate,
// rebuilds role links and runs detectors before publishing. A mutation or
// preparation failure discards the candidate and leaves the active snapshot
// unchanged.
func (h *HotReloadEnforcer) UpdatePolicy(mutate func(*Enforcer) error) (*PolicySnapshot, error) {
	if mutate == nil {
		return nil, errors.New("hot reload: policy mutator is nil")
	}

	return h.Update(func(previous *PolicySnapshot, _ uint64) (*Enforcer, error) {
		candidate, err := clonePolicyEnforcer(previous.Enforcer())
		if err != nil {
			return nil, err
		}
		if err := mutate(candidate); err != nil {
			return nil, err
		}
		if err := preparePolicySnapshot(candidate); err != nil {
			return nil, err
		}
		return candidate, nil
	})
}

// Rollback restores the most recently retained previous snapshot.
func (h *HotReloadEnforcer) Rollback() (*PolicySnapshot, error) {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()

	if len(h.history) == 0 {
		return nil, ErrHotReloadNoPreviousSnapshot
	}
	target := h.history[len(h.history)-1]
	h.history = h.history[:len(h.history)-1]
	h.current.Store(target)
	return target, nil
}

// RollbackToVersion restores a retained snapshot with the requested version.
func (h *HotReloadEnforcer) RollbackToVersion(version uint64) (*PolicySnapshot, error) {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()

	if h.CurrentVersion() == version {
		return h.Current(), nil
	}
	for index := len(h.history) - 1; index >= 0; index-- {
		if h.history[index].Version() != version {
			continue
		}
		target := h.history[index]
		h.history = h.history[:index]
		h.current.Store(target)
		return target, nil
	}
	return nil, fmt.Errorf("hot reload: snapshot version %d is not retained", version)
}

// Previous returns the most recently retained previous snapshot, or nil.
func (h *HotReloadEnforcer) Previous() *PolicySnapshot {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	if len(h.history) == 0 {
		return nil
	}
	return h.history[len(h.history)-1]
}

// HistoryVersions returns retained previous snapshot versions from oldest to newest.
func (h *HotReloadEnforcer) HistoryVersions() []uint64 {
	h.updateMu.Lock()
	defer h.updateMu.Unlock()
	versions := make([]uint64, 0, len(h.history))
	for _, snapshot := range h.history {
		versions = append(versions, snapshot.Version())
	}
	return versions
}

func (h *HotReloadEnforcer) publishLocked(previous *PolicySnapshot, next *PolicySnapshot) {
	h.current.Store(next)
	if h.historyLimit == 0 {
		return
	}

	h.history = append(h.history, previous)
	if h.historyLimit > 0 && len(h.history) > h.historyLimit {
		keep := h.history[len(h.history)-h.historyLimit:]
		h.history = append([]*PolicySnapshot(nil), keep...)
	}
}

func clonePolicyEnforcer(source *Enforcer) (*Enforcer, error) {
	if source == nil {
		return nil, errors.New("hot reload: source enforcer is nil")
	}

	candidateModel := source.model.Copy()
	candidate, err := NewEnforcer(candidateModel)
	if err != nil {
		return nil, err
	}

	for name, function := range source.fm.GetFunctions() {
		candidate.fm.AddFunction(name, function)
	}

	candidate.modelPath = source.modelPath
	candidate.eft = source.eft
	candidate.adapter = source.adapter
	candidate.watcher = source.watcher
	candidate.dispatcher = source.dispatcher
	candidate.logger = source.logger
	candidate.detectors = append([]detector.Detector(nil), source.detectors...)
	candidate.enabled = source.enabled
	candidate.autoSave = false
	candidate.autoBuildRoleLinks = source.autoBuildRoleLinks
	candidate.autoNotifyWatcher = false
	candidate.autoNotifyDispatcher = false
	candidate.acceptJsonRequest = source.acceptJsonRequest
	candidate.gFunctionCache = source.gFunctionCache
	candidate.disableMatcherIndex = source.disableMatcherIndex

	return candidate, nil
}

func preparePolicySnapshot(candidate *Enforcer) error {
	if err := validateSnapshotPolicyShape(candidate.model); err != nil {
		return err
	}
	if err := candidate.rebuildRoleLinks(candidate.model); err != nil {
		return err
	}
	if err := candidate.rebuildConditionalRoleLinks(candidate.model); err != nil {
		return err
	}
	return candidate.RunDetections()
}

func validateSnapshotPolicyShape(m model.Model) error {
	for ptype, assertion := range m["p"] {
		for index, rule := range assertion.Policy {
			if len(rule) != len(assertion.Tokens) {
				return fmt.Errorf(
					"hot reload: invalid policy size for %s at rule %d: expected %d fields, got %d: %v",
					ptype, index, len(assertion.Tokens), len(rule), rule,
				)
			}
		}
	}
	return nil
}
