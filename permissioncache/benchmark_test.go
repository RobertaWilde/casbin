package permissioncache

import (
	"context"
	"testing"

	pcache "github.com/casbin/casbin/v3/persist/cache"
)

func BenchmarkPermissionCacheGetHit(b *testing.B) {
	cache := NewCache(DefaultMaxEntries)
	if err := cache.Set("stable-decision-key", true); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = cache.Get("stable-decision-key")
		}
	})
}

func BenchmarkLegacyConcurrentCacheGetHit(b *testing.B) {
	legacy, err := pcache.NewConcurrentCache(pcache.DefaultConcurrentCacheSize)
	if err != nil {
		b.Fatal(err)
	}
	if err := legacy.Set("stable-decision-key", true); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = legacy.Get("stable-decision-key")
		}
	})
}

func BenchmarkPermissionAuthorizerHit(b *testing.B) {
	cache := NewCache(DefaultMaxEntries)
	if err := cache.Set("stable-decision-key", true); err != nil {
		b.Fatal(err)
	}
	authorizer := NewAuthorizer(cache, DeciderFunc(func(context.Context, Request) (bool, error) {
		b.Fatal("decider should not be called on a cache hit")
		return true, nil
	}))
	request := Request{Key: "stable-decision-key"}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = authorizer.Allow(context.Background(), request)
		}
	})
}
