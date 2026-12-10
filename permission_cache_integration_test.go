package casbin

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/casbin/casbin/v3/permissioncache"
)

func newPermissionTestEnforcer(t *testing.T) *Enforcer {
	t.Helper()
	enforcer, err := NewEnforcer("examples/rbac_model.conf")
	if err != nil {
		t.Fatalf("NewEnforcer: %v", err)
	}
	return enforcer
}

func mustAddPolicy(t *testing.T, enforcer *Enforcer, params ...string) {
	t.Helper()
	added, err := enforcer.AddPolicy(toInterfaceSlice(params...)...)
	if err != nil {
		t.Fatalf("AddPolicy(%v): %v", params, err)
	}
	if !added {
		t.Fatalf("AddPolicy(%v) returned false", params)
	}
}

func mustAddGroupingPolicy(t *testing.T, enforcer *Enforcer, params ...string) {
	t.Helper()
	added, err := enforcer.AddGroupingPolicy(toInterfaceSlice(params...)...)
	if err != nil {
		t.Fatalf("AddGroupingPolicy(%v): %v", params, err)
	}
	if !added {
		t.Fatalf("AddGroupingPolicy(%v) returned false", params)
	}
}

func toInterfaceSlice(values ...string) []interface{} {
	result := make([]interface{}, len(values))
	for i, value := range values {
		result[i] = value
	}
	return result
}

func assertPermission(t *testing.T, cache *PermissionCache, ctx context.Context, enforcer DecisionEnforcer, want bool, params ...interface{}) {
	t.Helper()
	got, err := cache.Authorize(ctx, enforcer, params...)
	if err != nil {
		t.Fatalf("Authorize(%v): %v", params, err)
	}
	if got != want {
		t.Fatalf("Authorize(%v) = %t, want %t", params, got, want)
	}
}

func TestPermissionCacheCasbinFourChangePaths(t *testing.T) {
	ctx := context.Background()

	t.Run("role change invalidates subject decisions", func(t *testing.T) {
		enforcer := newPermissionTestEnforcer(t)
		mustAddPolicy(t, enforcer, "role-admin", "data2", "read")
		mustAddGroupingPolicy(t, enforcer, "alice", "role-admin")
		cache := NewPermissionCache(1000)
		params := []interface{}{"alice", "data2", "read"}

		assertPermission(t, cache, ctx, enforcer, true, params...)
		removed, err := cache.RevokeRoleForUser(enforcer, "alice", "role-admin")
		if err != nil || !removed {
			t.Fatalf("RevokeRoleForUser = (%t, %v), want (true, nil)", removed, err)
		}
		assertPermission(t, cache, ctx, enforcer, false, params...)
	})

	t.Run("policy change clears decision cache", func(t *testing.T) {
		enforcer := newPermissionTestEnforcer(t)
		mustAddPolicy(t, enforcer, "bob", "data2", "write")
		cache := NewPermissionCache(1000)
		params := []interface{}{"bob", "data2", "write"}

		assertPermission(t, cache, ctx, enforcer, true, params...)
		changed, err := cache.ChangePolicy(func() (bool, error) {
			return enforcer.RemovePolicy("bob", "data2", "write")
		})
		if err != nil || !changed {
			t.Fatalf("ChangePolicy = (%t, %v), want (true, nil)", changed, err)
		}
		assertPermission(t, cache, ctx, enforcer, false, params...)
	})

	t.Run("single revocation invalidates one account", func(t *testing.T) {
		enforcer := newPermissionTestEnforcer(t)
		mustAddPolicy(t, enforcer, "carol", "data3", "read")
		cache := NewPermissionCache(1000)
		params := []interface{}{"carol", "data3", "read"}

		assertPermission(t, cache, ctx, enforcer, true, params...)
		removed, err := enforcer.RemovePolicy("carol", "data3", "read")
		if err != nil || !removed {
			t.Fatalf("RemovePolicy = (%t, %v), want (true, nil)", removed, err)
		}
		cache.RevokeSubject("carol")
		assertPermission(t, cache, ctx, enforcer, false, params...)
	})

	t.Run("batch revocation invalidates multiple accounts", func(t *testing.T) {
		enforcer := newPermissionTestEnforcer(t)
		cache := NewPermissionCache(1000)
		for i := 1; i <= 3; i++ {
			user := fmt.Sprintf("batch-%d", i)
			mustAddPolicy(t, enforcer, user, "data-batch", "read")
			assertPermission(t, cache, ctx, enforcer, true, user, "data-batch", "read")
		}

		if err := cache.RevokeUsers(enforcer, []string{"batch-1", "batch-2"}); err != nil {
			t.Fatalf("RevokeUsers: %v", err)
		}
		assertPermission(t, cache, ctx, enforcer, false, "batch-1", "data-batch", "read")
		assertPermission(t, cache, ctx, enforcer, false, "batch-2", "data-batch", "read")
		assertPermission(t, cache, ctx, enforcer, true, "batch-3", "data-batch", "read")
	})
}

func TestPermissionCacheCasbinSignedNoticeEndToEnd(t *testing.T) {
	ctx := context.Background()
	secret := []byte("casbin-notice-secret")
	enforcer := newPermissionTestEnforcer(t)
	mustAddPolicy(t, enforcer, "alice", "data1", "read")
	cache := NewPermissionCache(100, permissioncache.WithNoticeValidator(
		permissioncache.NewHMACNoticeValidator(secret, "policy-control-plane"),
	))
	params := []interface{}{"alice", "data1", "read"}

	assertPermission(t, cache, ctx, enforcer, true, params...)

	forged := permissioncache.Notice{
		ID:     "forged-clear",
		Source: "policy-control-plane",
		Scope:  permissioncache.ScopeAll,
	}
	if err := cache.HandleNotice(forged); !errors.Is(err, permissioncache.ErrInvalidNotice) {
		t.Fatalf("forged notice error = %v, want ErrInvalidNotice", err)
	}
	assertPermission(t, cache, ctx, enforcer, true, params...)

	if removed, err := enforcer.RemovePolicy("alice", "data1", "read"); err != nil || !removed {
		t.Fatalf("RemovePolicy = (%t, %v)", removed, err)
	}
	notice := permissioncache.Notice{
		ID:        "revoke-alice-001",
		Source:    "policy-control-plane",
		Scope:     permissioncache.ScopeSubject,
		Subject:   "alice",
		Revision:  1,
		Timestamp: time.Unix(1_700_000_000, 0),
	}
	notice.Signature = permissioncache.SignNotice(secret, notice)
	if err := cache.HandleNotice(notice); err != nil {
		t.Fatalf("valid revocation notice: %v", err)
	}
	assertPermission(t, cache, ctx, enforcer, false, params...)

	stats := cache.Cache().Stats()
	if stats.RejectedNotices != 1 || stats.NoticesAccepted != 1 {
		t.Fatalf("notice stats = rejected %d accepted %d, want 1/1", stats.RejectedNotices, stats.NoticesAccepted)
	}
}

func TestPermissionCacheCasbinThousandConcurrentRace(t *testing.T) {
	const concurrentAuths = 1000

	enforcer, err := NewSyncedEnforcer("examples/rbac_model.conf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enforcer.AddPolicy("alice", "data1", "read"); err != nil {
		t.Fatal(err)
	}
	cache := NewPermissionCache(4096)
	ctx := context.Background()
	params := []interface{}{"alice", "data1", "read"}

	assertPermission(t, cache, ctx, enforcer, true, params...)

	start := make(chan struct{})
	var wg sync.WaitGroup
	var errorsCount int64
	for i := 0; i < concurrentAuths; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := cache.Authorize(ctx, enforcer, params...); err != nil {
				atomic.AddInt64(&errorsCount, 1)
			}
		}()
	}

	close(start)
	if removed, err := enforcer.RemovePolicy("alice", "data1", "read"); err != nil || !removed {
		t.Fatalf("concurrent revocation RemovePolicy = (%t, %v)", removed, err)
	}
	cache.RevokeSubject("alice")
	wg.Wait()

	if atomic.LoadInt64(&errorsCount) != 0 {
		t.Fatalf("%d concurrent authorizations returned errors", errorsCount)
	}
	assertPermission(t, cache, ctx, enforcer, false, params...)
	if size := cache.Cache().Len(); size > 4096 {
		t.Fatalf("cache size %d exceeds hard cap 4096", size)
	}
}

func TestCachedEnforcerCanUsePermissionCacheBarrier(t *testing.T) {
	enforcer, err := NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	component := permissioncache.NewCache(1000)
	enforcer.SetCache(component)
	if !enforcer.concurrentCache {
		t.Fatal("permissioncache.Cache should be detected as concurrency-safe")
	}

	if allowed, err := enforcer.Enforce("alice", "data1", "read"); err != nil || !allowed {
		t.Fatalf("initial Enforce = (%t, %v), want (true, nil)", allowed, err)
	}
	removed, err := enforcer.RemovePolicy("alice", "data1", "read")
	if err != nil || !removed {
		t.Fatalf("RemovePolicy = (%t, %v)", removed, err)
	}
	if allowed, err := enforcer.Enforce("alice", "data1", "read"); err != nil || allowed {
		t.Fatalf("post-revocation Enforce = (%t, %v), want (false, nil)", allowed, err)
	}
	if stats := component.Stats(); stats.StaleStoresRejected != 0 {
		t.Fatalf("unexpected stale stores: %d", stats.StaleStoresRejected)
	}
}
