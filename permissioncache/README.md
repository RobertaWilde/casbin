# permissioncache

`permissioncache` is a concurrency-safe decision cache with explicit permission
invalidation. It is intended to be called directly by an authorization flow and
to replace the unsafe pattern of keeping a cached allow decision after a role,
policy, account, or batch revocation changes.

## Invalidation scenarios

| Change | Call after the policy transaction commits |
| --- | --- |
| Role assignment or role definition change | `InvalidateRoleChange(role, affectedSubjects...)` |
| Policy rule change | `InvalidatePolicyChange(policyRef, keys...)`, or `InvalidateAll` for broad changes |
| Single account revocation | `RevokeSubject(subject)` / `InvalidateSubject(subject)` |
| Batch revocation | `RevokeSubjects(subjects)` / `InvalidateKeys(keys)` |
| External notification | `HandleNotice(notice)` after signature/source validation |

The Casbin adapter in the root package provides workflow helpers such as
`RevokeRoleForUser`, `RevokeAllRolesForUser`, `RevokeUser`, `RevokeUsers`, and
`ChangePolicy`.

## Direct authorization flow

```go
cache := permissioncache.NewCache(100000,
    permissioncache.WithNoticeValidator(
        permissioncache.NewHMACNoticeValidator(secret, "policy-control-plane"),
    ),
)

authorizer := permissioncache.NewAuthorizer(
    cache,
    permissioncache.DeciderFunc(func(ctx context.Context, request permissioncache.Request) (bool, error) {
        return enforcer.Enforce(request.Params...)
    }),
)

allowed, err := authorizer.Allow(ctx, permissioncache.Request{
    Subject: "alice",
    Params:  []interface{}{"alice", "data1", "read"},
    Tags:    []string{permissioncache.RoleTag("admin")},
})
```

For Casbin requests that use the repository's collision-free cache key encoding,
use the root adapter:

```go
pc := casbin.NewPermissionCache(100000,
    permissioncache.WithNoticeValidator(
        permissioncache.NewHMACNoticeValidator(secret, "policy-control-plane"),
    ),
)

allowed, err := pc.Authorize(ctx, enforcer, "alice", "data1", "read")

// After e.DeleteRoleForUser("alice", "admin") commits:
pc.InvalidateRoleChange("admin", "alice")

// After a direct policy removal commits:
pc.InvalidatePolicyChange("p:alice:data1:read")

// Single and batch account revocation:
pc.RevokeSubject("alice")
pc.RevokeSubjects([]string{"alice", "bob"})
```

The component also implements `persist/cache.Cache`, so an existing
`CachedEnforcer` can use it without changing request call sites:

```go
cached, _ := casbin.NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
cached.SetCache(cache)
```

## Security and concurrency guarantees

- Every cache has a hard entry cap. New entries evict the oldest insertion-order
  candidate when the cap is reached; concurrent writes are counted under one
  mutation lock.
- The read path uses `sync.Map` and does not take the mutation lock.
- Each authorization miss captures an invalidation barrier before calling the
  authoritative engine. `StoreChecked` rejects the fill if an invalidation
  advanced the barrier during evaluation, so a revoked decision cannot be
  repopulated by a racing cache fill.
- Invalidation deletes matching tag/key entries and advances the barrier before
  returning; subsequent reads cannot observe the removed entries.
- External notices require a `NoticeValidator`. With no validator configured,
  `HandleNotice` fails closed. The built-in HMAC-SHA256 validator checks the
  canonical notice payload and optional trusted source list.
- Forged or malformed notices return `ErrInvalidNotice`, increment
  `Metrics.RejectedNotices`, emit a warning through the optional logger, and are
  retained in the bounded `Rejections()` ring. A panicking validator is
  recovered and reported as a rejection.
- Authenticated out-of-order notices are still applied because invalidation is
  idempotent deletion. The number of late revisions is exposed in
  `Metrics.OutOfOrderNotices`. Duplicate notice IDs are bounded and reported as
  `ErrDuplicateNotice`.

Invalidation must be invoked after the underlying policy/role transaction has
committed. The barrier prevents cache-fill races around that ordering, but it
cannot make an uncommitted policy change visible to the authoritative engine.

## Verification

```bash
go test ./permissioncache -count=1
go test -race ./permissioncache
go test -race . -run 'TestPermissionCache|TestCachedEnforcerCanUsePermissionCacheBarrier'
go test ./...
```

Local benchmarks with Go 1.27.1 on Linux/amd64 and `-cpu=1` showed the optimized
hit path at about `7.96 ns/op` versus the existing `ConcurrentCache` at about
`9.09 ns/op`. The Casbin adapter hit path averaged about `51.75 ns/op` versus
the existing `CachedEnforcer` at about `66.57 ns/op`; the drop-in
`CachedEnforcer.SetCache(component)` path averaged about `64.90 ns/op`, below
the `1.05x` overhead target.
