package permissioncache

import (
	"fmt"
	"sync/atomic"
	"time"
)

// Scope identifies the permission change represented by an invalidation notice.
type Scope string

const (
	// ScopeAll invalidates every cached decision.
	ScopeAll Scope = "all"
	// ScopeSubject invalidates decisions indexed by an account/subject tag.
	ScopeSubject Scope = "subject"
	// ScopeRole invalidates decisions indexed by a role tag and affected subjects.
	ScopeRole Scope = "role"
	// ScopePolicy invalidates decisions indexed by a policy reference or keys.
	ScopePolicy Scope = "policy"
	// ScopeKeys invalidates an explicit set of cache keys.
	ScopeKeys Scope = "keys"
	// ScopeBatch invalidates a batch of subjects, tags, and/or keys.
	ScopeBatch Scope = "batch"
	// ScopeTags invalidates arbitrary canonical tags.
	ScopeTags Scope = "tags"
)

// Notice is either a trusted local invalidation request or an externally
// delivered notification. External notices must pass the configured Validator.
type Notice struct {
	ID        string
	Source    string
	Scope     Scope
	Revision  uint64
	Sequence  uint64
	Timestamp time.Time
	Subject   string
	Role      string
	Policy    string
	Subjects  []string
	Keys      []string
	Tags      []string
	Reason    string
	Signature []byte
}

// InvalidationResult describes the effect of applying one invalidation.
type InvalidationResult struct {
	Revision       uint64
	Scope          Scope
	NoticeID       string
	MatchedEntries int
	RemovedEntries int
	OutOfOrder     bool
}

// RejectionRecord is a bounded, observable record of a rejected notice.
type RejectionRecord struct {
	At       time.Time
	NoticeID string
	Source   string
	Scope    string
	Reason   string
}

// SubjectTag returns the canonical index tag for an authorization subject.
func SubjectTag(subject string) string {
	return "subject:" + subject
}

// RoleTag returns the canonical index tag for a role.
func RoleTag(role string) string {
	return "role:" + role
}

// PolicyTag returns the canonical index tag for a policy reference.
func PolicyTag(policy string) string {
	return "policy:" + policy
}

// InvalidateAll removes every cached decision. It is the fail-safe path for
// changes whose dependency graph is not fully tagged.
func (c *Cache) InvalidateAll(reason ...string) InvalidationResult {
	notice := Notice{Scope: ScopeAll}
	if len(reason) > 0 {
		notice.Reason = reason[0]
	}
	return c.applyLocal(notice)
}

// InvalidateSubject immediately removes all decisions tagged for one subject.
func (c *Cache) InvalidateSubject(subject string) InvalidationResult {
	return c.applyLocal(Notice{
		Scope:   ScopeSubject,
		Subject: subject,
		Tags:    []string{SubjectTag(subject)},
	})
}

// InvalidateUser is an alias for InvalidateSubject.
func (c *Cache) InvalidateUser(user string) InvalidationResult {
	return c.InvalidateSubject(user)
}

// RevokeSubject is the revocation-oriented alias for InvalidateSubject.
func (c *Cache) RevokeSubject(subject string) InvalidationResult {
	return c.InvalidateSubject(subject)
}

// InvalidateRole removes decisions tagged with a role. Callers that know the
// affected account IDs should pass them as affectedSubjects so direct subject
// indexes are also covered.
func (c *Cache) InvalidateRole(role string, affectedSubjects ...string) InvalidationResult {
	return c.InvalidateRoleChange(role, affectedSubjects...)
}

// InvalidateRoleChange handles a role assignment, removal, or role definition
// change for the supplied affected subjects.
func (c *Cache) InvalidateRoleChange(role string, affectedSubjects ...string) InvalidationResult {
	tags := make([]string, 0, len(affectedSubjects)+1)
	if role != "" {
		tags = append(tags, RoleTag(role))
	}
	subjects := make([]string, 0, len(affectedSubjects))
	for _, subject := range affectedSubjects {
		if subject == "" {
			continue
		}
		subjects = append(subjects, subject)
		tags = append(tags, SubjectTag(subject))
	}
	return c.applyLocal(Notice{
		Scope:    ScopeRole,
		Role:     role,
		Subjects: subjects,
		Tags:     tags,
	})
}

// InvalidatePolicy removes decisions associated with a policy tag or explicit
// keys. For an untagged broad policy change, use InvalidateAll.
func (c *Cache) InvalidatePolicy(policyID string, keys ...string) InvalidationResult {
	return c.InvalidatePolicyChange(policyID, keys...)
}

// InvalidatePolicyChange handles a policy rule change. A non-empty policyRef
// selects PolicyTag(policyRef); explicit keys are always removed.
func (c *Cache) InvalidatePolicyChange(policyRef string, keys ...string) InvalidationResult {
	noticeKeys := append([]string(nil), keys...)
	tags := make([]string, 0, 1)
	if policyRef != "" {
		tags = append(tags, PolicyTag(policyRef))
	}
	return c.applyLocal(Notice{
		Scope:  ScopePolicy,
		Policy: policyRef,
		Keys:   noticeKeys,
		Tags:   tags,
	})
}

// InvalidateKeys removes an explicit set of decision cache keys.
func (c *Cache) InvalidateKeys(keys []string) InvalidationResult {
	return c.applyLocal(Notice{Scope: ScopeKeys, Keys: append([]string(nil), keys...)})
}

// InvalidateSubjects performs one batch invalidation for many accounts.
func (c *Cache) InvalidateSubjects(subjects []string) InvalidationResult {
	tags := make([]string, 0, len(subjects))
	normalized := make([]string, 0, len(subjects))
	for _, subject := range subjects {
		if subject == "" {
			continue
		}
		normalized = append(normalized, subject)
		tags = append(tags, SubjectTag(subject))
	}
	return c.applyLocal(Notice{
		Scope:    ScopeBatch,
		Subjects: normalized,
		Tags:     tags,
	})
}

// RevokeSubjects is the revocation-oriented alias for InvalidateSubjects.
func (c *Cache) RevokeSubjects(subjects []string) InvalidationResult {
	return c.InvalidateSubjects(subjects)
}

// InvalidateTags removes every decision carrying any of the supplied tags.
func (c *Cache) InvalidateTags(tags []string) InvalidationResult {
	return c.applyLocal(Notice{Scope: ScopeTags, Tags: append([]string(nil), tags...)})
}

// Invalidate applies a trusted in-process notice.
func (c *Cache) Invalidate(notice Notice) (InvalidationResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applyNoticeLocked(notice)
}

// HandleNotice validates and applies an externally delivered invalidation
// notice. Invalid notices never panic the cache and are counted, logged, and
// retained in the recent rejection buffer. Out-of-order authenticated notices
// are still applied because invalidation is idempotent and only deletes state.
func (c *Cache) HandleNotice(notice Notice) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = c.recordRejection(notice, fmt.Errorf("panic recovered: %v", recovered))
		}
	}()

	if c.validator == nil {
		return c.recordRejection(notice, ErrNoticeValidatorRequired)
	}
	if err := c.validator(notice); err != nil {
		return c.recordRejection(notice, err)
	}
	if err := validateNoticeShape(notice); err != nil {
		return c.recordRejection(notice, err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if notice.ID != "" {
		if _, exists := c.seenNoticeIDs[notice.ID]; exists {
			atomic.AddUint64(&c.metrics.DuplicateNotices, 1)
			c.logger.Warnf("permissioncache: duplicate invalidation notice id=%q source=%q", notice.ID, notice.Source)
			return fmt.Errorf("%w: %s", ErrDuplicateNotice, notice.ID)
		}
		c.rememberNoticeIDLocked(notice.ID, notice.Revision)
	}

	outOfOrder := false
	if notice.Revision > 0 && notice.Revision < c.lastExternalRevision {
		outOfOrder = true
		atomic.AddUint64(&c.metrics.OutOfOrderNotices, 1)
		c.logger.Warnf("permissioncache: out-of-order invalidation notice id=%q revision=%d last=%d; applying idempotent deletion",
			notice.ID, notice.Revision, c.lastExternalRevision)
	}
	if notice.Revision > c.lastExternalRevision {
		c.lastExternalRevision = notice.Revision
	}

	result, err := c.applyNoticeLocked(notice)
	if err != nil {
		return c.recordRejection(notice, err)
	}
	atomic.AddUint64(&c.metrics.NoticesAccepted, 1)
	if outOfOrder {
		result.OutOfOrder = true
	}
	return nil
}

func (c *Cache) applyLocal(notice Notice) InvalidationResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	result, _ := c.applyNoticeLocked(notice)
	return result
}

func (c *Cache) applyNoticeLocked(notice Notice) (InvalidationResult, error) {
	result := InvalidationResult{Scope: notice.Scope, NoticeID: notice.ID}

	var keys []string
	switch notice.Scope {
	case ScopeAll, "":
		result.MatchedEntries = c.size
		result.RemovedEntries = c.clearLocked()
	case ScopeSubject:
		tags := append([]string{SubjectTag(notice.Subject)}, notice.Tags...)
		keys = append(c.keysForTagsLocked(tags), notice.Keys...)
	case ScopeRole:
		tags := append([]string{RoleTag(notice.Role)}, notice.Tags...)
		for _, subject := range notice.Subjects {
			tags = append(tags, SubjectTag(subject))
		}
		keys = append(c.keysForTagsLocked(tags), notice.Keys...)
	case ScopePolicy:
		tags := append([]string{PolicyTag(notice.Policy)}, notice.Tags...)
		keys = append(c.keysForTagsLocked(tags), notice.Keys...)
	case ScopeKeys:
		keys = append([]string(nil), notice.Keys...)
	case ScopeBatch:
		tags := append([]string(notice.Tags), make([]string, 0, len(notice.Subjects))...)
		for _, subject := range notice.Subjects {
			tags = append(tags, SubjectTag(subject))
		}
		keys = append(c.keysForTagsLocked(tags), notice.Keys...)
	case ScopeTags:
		keys = c.keysForTagsLocked(notice.Tags)
		keys = append(keys, notice.Keys...)
	default:
		return result, fmt.Errorf("%w: unsupported scope %q", ErrInvalidNotice, notice.Scope)
	}

	if notice.Scope != ScopeAll && notice.Scope != "" {
		keys = uniqueStrings(keys)
		result.MatchedEntries = len(keys)
		for _, key := range keys {
			if c.deleteKeyLocked(key) {
				result.RemovedEntries++
			}
		}
	}

	atomic.AddUint64(&c.barrier, 1)
	result.Revision = atomic.LoadUint64(&c.barrier)
	atomic.AddUint64(&c.metrics.Invalidations, 1)
	atomic.AddUint64(&c.metrics.RemovedEntries, uint64(result.RemovedEntries))
	return result, nil
}

func (c *Cache) rememberNoticeIDLocked(id string, revision uint64) {
	c.seenNoticeIDs[id] = revision
	c.noticeOrder = append(c.noticeOrder, id)
	if len(c.noticeOrder) > c.noticeHistory {
		expiredID := c.noticeOrder[0]
		c.noticeOrder = c.noticeOrder[1:]
		delete(c.seenNoticeIDs, expiredID)
	}
}

func validateNoticeShape(notice Notice) error {
	switch notice.Scope {
	case ScopeAll, ScopeSubject, ScopeRole, ScopePolicy, ScopeKeys, ScopeBatch, ScopeTags:
		return nil
	default:
		return fmt.Errorf("%w: empty or unknown scope", ErrInvalidNotice)
	}
}
