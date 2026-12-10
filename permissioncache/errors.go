package permissioncache

import (
	"errors"

	pcache "github.com/casbin/casbin/v3/persist/cache"
)

// ErrNoSuchKey is returned when a decision is not present in the cache. It is
// the same sentinel used by the repository's cache.Cache interface.
var ErrNoSuchKey = pcache.ErrNoSuchKey

// ErrInvalidNotice means an invalidation notification failed validation or
// contained an unsupported scope.
var ErrInvalidNotice = errors.New("permissioncache: invalid invalidation notice")

// ErrNoticeValidatorRequired is returned for external notifications when no
// authenticator was configured. The secure default is to reject such notices.
var ErrNoticeValidatorRequired = errors.New("permissioncache: notice validator is required")

// ErrDuplicateNotice means the same notification ID was already applied.
var ErrDuplicateNotice = errors.New("permissioncache: duplicate invalidation notice")

// ErrStaleStore means a cache fill started before an invalidation barrier and
// therefore must not overwrite the post-invalidation cache.
var ErrStaleStore = errors.New("permissioncache: stale cache store rejected")

// ErrEmptyKey means an authorization request did not produce a cache key.
var ErrEmptyKey = errors.New("permissioncache: empty cache key")
