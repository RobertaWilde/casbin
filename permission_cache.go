package casbin

import (
	"context"
	stderrors "errors"
	"time"

	"github.com/casbin/casbin/v3/permissioncache"
)

// PermissionCache is the Casbin-facing adapter for
// permissioncache.Cache. It keeps the component independent from Casbin while
// using Casbin's collision-free decision key encoding.
type PermissionCache struct {
	cache *permissioncache.Cache
}

// DecisionEnforcer is the minimal Casbin enforcement surface used by the
// cache adapter. Both *Enforcer and *SyncedEnforcer satisfy it.
type DecisionEnforcer interface {
	Enforce(rvals ...interface{}) (bool, error)
}

// NewPermissionCache creates a permission invalidation component with a hard
// entry limit. A non-positive maxEntries uses permissioncache.DefaultMaxEntries.
func NewPermissionCache(maxEntries int, options ...permissioncache.Option) *PermissionCache {
	if maxEntries <= 0 {
		maxEntries = permissioncache.DefaultMaxEntries
	}
	return &PermissionCache{cache: permissioncache.NewCache(maxEntries, options...)}
}

// Cache returns the underlying component for advanced configuration and metrics.
func (p *PermissionCache) Cache() *permissioncache.Cache {
	return p.cache
}

// Authorize evaluates a Casbin request through the permission cache. On a cache
// miss it calls the enforcement engine and uses the invalidation barrier to
// reject fills that raced a revocation. Pass the base *Enforcer or
// *SyncedEnforcer as the authoritative engine; do not pass another
// CachedEnforcer, which owns a separate decision cache.
func (p *PermissionCache) Authorize(ctx context.Context, enforcer DecisionEnforcer, params ...interface{}) (bool, error) {
	return p.AuthorizeWithTags(ctx, enforcer, nil, 0, params...)
}

// AuthorizeWithTags behaves like Authorize and attaches extra invalidation tags
// such as the caller's current role IDs. The first string parameter is always
// tagged as the request subject when present.
func (p *PermissionCache) AuthorizeWithTags(ctx context.Context, enforcer DecisionEnforcer, tags []string, ttl time.Duration, params ...interface{}) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key, ok := GetCacheKey(params...)
	if !ok {
		return enforcer.Enforce(params...)
	}

	if allowed, err := p.cache.Get(key); err == nil {
		return allowed, nil
	} else if !stderrors.Is(err, permissioncache.ErrNoSuchKey) {
		return false, err
	}

	barrier := p.cache.BeginBarrier()
	allowed, err := enforcer.Enforce(params...)
	if err != nil {
		return false, err
	}

	requestTags := make([]string, 0, len(tags)+1)
	if len(params) > 0 {
		if subject, ok := params[0].(string); ok && subject != "" {
			requestTags = append(requestTags, permissioncache.SubjectTag(subject))
		}
	}
	requestTags = append(requestTags, tags...)

	if _, err := p.cache.StoreChecked(key, allowed, requestTags, ttl, barrier); err != nil &&
		!stderrors.Is(err, permissioncache.ErrStaleStore) {
		return false, err
	}
	return allowed, nil
}

// InvalidateAll is the fail-safe invalidation for an untagged broad policy change.
func (p *PermissionCache) InvalidateAll(reason ...string) permissioncache.InvalidationResult {
	return p.cache.InvalidateAll(reason...)
}

// InvalidateRoleChange invalidates role and affected-subject indexes.
func (p *PermissionCache) InvalidateRoleChange(role string, affectedSubjects ...string) permissioncache.InvalidationResult {
	return p.cache.InvalidateRoleChange(role, affectedSubjects...)
}

// InvalidatePolicyChange invalidates a policy tag and/or explicit decision keys.
func (p *PermissionCache) InvalidatePolicyChange(policyRef string, keys ...string) permissioncache.InvalidationResult {
	return p.cache.InvalidatePolicyChange(policyRef, keys...)
}

// RevokeSubject immediately invalidates all decisions cached for one account.
func (p *PermissionCache) RevokeSubject(subject string) permissioncache.InvalidationResult {
	return p.cache.RevokeSubject(subject)
}

// RevokeSubjects immediately invalidates decisions for a batch of accounts.
func (p *PermissionCache) RevokeSubjects(subjects []string) permissioncache.InvalidationResult {
	return p.cache.RevokeSubjects(subjects)
}

// InvalidateKeys removes an explicit batch of decision keys.
func (p *PermissionCache) InvalidateKeys(keys []string) permissioncache.InvalidationResult {
	return p.cache.InvalidateKeys(keys)
}

// HandleNotice authenticates and applies an external invalidation notification.
func (p *PermissionCache) HandleNotice(notice permissioncache.Notice) error {
	return p.cache.HandleNotice(notice)
}

// RevokeRoleForUser applies a Casbin role removal and invalidates the affected
// subject and role indexes after the policy mutation succeeds.
func (p *PermissionCache) RevokeRoleForUser(enforcer *Enforcer, user, role string, domain ...string) (bool, error) {
	removed, err := enforcer.DeleteRoleForUser(user, role, domain...)
	if err != nil {
		return removed, err
	}
	p.cache.InvalidateRoleChange(role, user)
	return removed, nil
}

// RevokeAllRolesForUser removes all role assignments for an account and
// invalidates every cached decision for that subject.
func (p *PermissionCache) RevokeAllRolesForUser(enforcer *Enforcer, user string, domain ...string) (bool, error) {
	removed, err := enforcer.DeleteRolesForUser(user, domain...)
	if err != nil {
		return removed, err
	}
	p.cache.RevokeSubject(user)
	return removed, nil
}

// RevokeUser deletes a Casbin user and invalidates that account's cache entries.
func (p *PermissionCache) RevokeUser(enforcer *Enforcer, user string) (bool, error) {
	removed, err := enforcer.DeleteUser(user)
	if err != nil {
		return removed, err
	}
	p.cache.RevokeSubject(user)
	return removed, nil
}

// RevokeUsers deletes a batch of Casbin users and performs one batch cache
// invalidation after all policy mutations complete.
func (p *PermissionCache) RevokeUsers(enforcer *Enforcer, users []string) error {
	for _, user := range users {
		if _, err := enforcer.DeleteUser(user); err != nil {
			return err
		}
	}
	p.cache.RevokeSubjects(users)
	return nil
}

// ChangePolicy runs a policy mutation and clears the decision cache after a
// successful change. The mutation function normally calls RemovePolicy,
// RemovePolicies, UpdatePolicy, or another management API.
func (p *PermissionCache) ChangePolicy(mutate func() (bool, error)) (bool, error) {
	changed, err := mutate()
	if err != nil {
		return changed, err
	}
	p.cache.InvalidateAll("policy change")
	return changed, nil
}
