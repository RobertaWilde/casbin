package casbin

import (
	"context"
	"testing"

	"github.com/casbin/casbin/v3/permissioncache"
)

func BenchmarkExistingCachedEnforcerDecisionHit(b *testing.B) {
	enforcer, err := NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		b.Fatal(err)
	}
	if _, err := enforcer.Enforce("alice", "data2", "read"); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = enforcer.Enforce("alice", "data2", "read")
		}
	})
}

func BenchmarkPermissionCacheAuthorizeDecisionHit(b *testing.B) {
	enforcer, err := NewEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		b.Fatal(err)
	}
	cache := NewPermissionCache(permissioncache.DefaultMaxEntries)
	ctx := context.Background()
	params := []interface{}{"alice", "data2", "read"}
	if _, err := cache.Authorize(ctx, enforcer, params...); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = cache.Authorize(ctx, enforcer, params...)
		}
	})
}

func BenchmarkCachedEnforcerWithPermissionCacheHit(b *testing.B) {
	enforcer, err := NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		b.Fatal(err)
	}
	component := permissioncache.NewCache(permissioncache.DefaultMaxEntries)
	enforcer.SetCache(component)
	if _, err := enforcer.Enforce("alice", "data2", "read"); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = enforcer.Enforce("alice", "data2", "read")
		}
	})
}
