package permissioncache

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustGet(t *testing.T, cache *Cache, key string, want bool) {
	t.Helper()
	got, err := cache.Get(key)
	if err != nil {
		t.Fatalf("Get(%q) returned error: %v", key, err)
	}
	if got != want {
		t.Fatalf("Get(%q) = %t, want %t", key, got, want)
	}
}

func assertMissing(t *testing.T, cache *Cache, key string) {
	t.Helper()
	if _, err := cache.Get(key); !errors.Is(err, ErrNoSuchKey) {
		t.Fatalf("Get(%q) error = %v, want ErrNoSuchKey", key, err)
	}
}

func TestCacheHardLimitSequential(t *testing.T) {
	cache := NewCache(16)

	for i := 0; i < 128; i++ {
		key := fmt.Sprintf("key-%03d", i)
		if err := cache.Set(key, i%2 == 0); err != nil {
			t.Fatalf("Set(%q): %v", key, err)
		}
		if size := cache.Len(); size > 16 {
			t.Fatalf("Len() = %d exceeds hard limit 16 after %d writes", size, i+1)
		}
	}
	if cache.Len() != 16 {
		t.Fatalf("Len() = %d, want exactly 16 at steady state", cache.Len())
	}
	mustGet(t, cache, "key-126", true)
	mustGet(t, cache, "key-127", false)
	if cache.MaxEntries() != 16 {
		t.Fatalf("MaxEntries() = %d, want 16", cache.MaxEntries())
	}
}

func TestCacheHardLimitParallel(t *testing.T) {
	cache := NewCache(32)
	const goroutines = 32
	const writesPerGoroutine = 100

	var wg sync.WaitGroup
	for goroutine := 0; goroutine < goroutines; goroutine++ {
		wg.Add(1)
		go func(goroutineID int) {
			defer wg.Done()
			for i := 0; i < writesPerGoroutine; i++ {
				key := fmt.Sprintf("g%d-key-%03d", goroutineID, i)
				if err := cache.Set(key, true); err != nil {
					t.Errorf("Set(%q): %v", key, err)
					return
				}
				if size := cache.Len(); size > 32 {
					t.Errorf("Len() = %d exceeds hard limit 32", size)
					return
				}
			}
		}(goroutine)
	}
	wg.Wait()

	if size := cache.Len(); size > 32 {
		t.Fatalf("final Len() = %d exceeds hard limit 32", size)
	}
}

func TestCacheTTLExpiration(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	cache := NewCache(10, WithClock(clock))

	if err := cache.Set("ttl", true, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	mustGet(t, cache, "ttl", true)

	now = now.Add(20 * time.Millisecond)
	assertMissing(t, cache, "ttl")
}

func TestTagInvalidationFourChangePaths(t *testing.T) {
	t.Run("role change", func(t *testing.T) {
		cache := NewCache(100)
		if err := cache.SetWithTags("alice-role-decision", true,
			[]string{SubjectTag("alice"), RoleTag("admin")}, 0); err != nil {
			t.Fatal(err)
		}
		if err := cache.SetWithTags("bob-role-decision", true,
			[]string{SubjectTag("bob"), RoleTag("viewer")}, 0); err != nil {
			t.Fatal(err)
		}

		result := cache.InvalidateRoleChange("admin", "alice")
		if result.RemovedEntries != 1 {
			t.Fatalf("RemovedEntries = %d, want 1", result.RemovedEntries)
		}
		assertMissing(t, cache, "alice-role-decision")
		mustGet(t, cache, "bob-role-decision", true)
	})

	t.Run("policy change", func(t *testing.T) {
		cache := NewCache(100)
		if err := cache.SetWithTags("policy-decision", true,
			[]string{PolicyTag("p:alice:data1:read")}, 0); err != nil {
			t.Fatal(err)
		}
		if err := cache.SetWithTags("other-policy-decision", true,
			[]string{PolicyTag("p:bob:data2:write")}, 0); err != nil {
			t.Fatal(err)
		}
		if err := cache.Set("explicit-policy-key", true); err != nil {
			t.Fatal(err)
		}

		cache.InvalidatePolicyChange("p:alice:data1:read")
		assertMissing(t, cache, "policy-decision")
		mustGet(t, cache, "other-policy-decision", true)

		cache.InvalidatePolicyChange("", "explicit-policy-key")
		assertMissing(t, cache, "explicit-policy-key")
	})

	t.Run("single revocation", func(t *testing.T) {
		cache := NewCache(100)
		for _, key := range []string{"alice:data1:read", "alice:data2:write"} {
			if err := cache.SetWithTags(key, true, []string{SubjectTag("alice")}, 0); err != nil {
				t.Fatal(err)
			}
		}
		if err := cache.SetWithTags("bob:data1:read", true, []string{SubjectTag("bob")}, 0); err != nil {
			t.Fatal(err)
		}

		cache.RevokeSubject("alice")
		assertMissing(t, cache, "alice:data1:read")
		assertMissing(t, cache, "alice:data2:write")
		mustGet(t, cache, "bob:data1:read", true)
	})

	t.Run("batch revocation", func(t *testing.T) {
		cache := NewCache(100)
		for _, subject := range []string{"user-1", "user-2", "user-3"} {
			key := subject + ":decision"
			if err := cache.SetWithTags(key, true, []string{SubjectTag(subject)}, 0); err != nil {
				t.Fatal(err)
			}
		}

		cache.RevokeSubjects([]string{"user-1", "user-2"})
		assertMissing(t, cache, "user-1:decision")
		assertMissing(t, cache, "user-2:decision")
		mustGet(t, cache, "user-3:decision", true)
	})
}

func TestInvalidateAllRemovesEveryEntryAndAdvancesBarrier(t *testing.T) {
	cache := NewCache(10)
	if err := cache.Set("a", true); err != nil {
		t.Fatal(err)
	}
	barrier := cache.BeginBarrier()

	result := cache.InvalidateAll("incident response")
	if result.RemovedEntries != 1 || result.Revision != barrier+1 {
		t.Fatalf("unexpected result: %+v, barrier=%d", result, barrier)
	}
	assertMissing(t, cache, "a")
	if cache.BeginBarrier() != barrier+1 {
		t.Fatal("barrier was not advanced")
	}
}

func TestStoreCheckedRejectsFillAcrossBarrier(t *testing.T) {
	cache := NewCache(10)
	key := "alice:data1:read"

	barrier := cache.BeginBarrier()
	stored, err := cache.StoreChecked(key, true, []string{SubjectTag("alice")}, 0, barrier)
	if err != nil || !stored {
		t.Fatalf("initial StoreChecked = (%v, %v), want (true, nil)", stored, err)
	}
	mustGet(t, cache, key, true)

	staleBarrier := cache.BeginBarrier()
	cache.RevokeSubject("alice")

	stored, err = cache.StoreChecked(key, true, []string{SubjectTag("alice")}, 0, staleBarrier)
	if stored || !errors.Is(err, ErrStaleStore) {
		t.Fatalf("stale StoreChecked = (%v, %v), want (false, ErrStaleStore)", stored, err)
	}
	assertMissing(t, cache, key)
	if stats := cache.Stats(); stats.StaleStoresRejected != 1 {
		t.Fatalf("StaleStoresRejected = %d, want 1", stats.StaleStoresRejected)
	}
}

func TestAuthorizerRecomputesAfterRevocation(t *testing.T) {
	cache := NewCache(100)
	var authoritativeAllowed int32 = 1
	decider := DeciderFunc(func(context.Context, Request) (bool, error) {
		return atomic.LoadInt32(&authoritativeAllowed) == 1, nil
	})
	authorizer := NewAuthorizer(cache, decider)
	request := Request{
		Subject: "alice",
		Params:  []interface{}{"alice", "data1", "read"},
	}

	allowed, err := authorizer.Allow(context.Background(), request)
	if err != nil || !allowed {
		t.Fatalf("initial Allow = (%t, %v), want (true, nil)", allowed, err)
	}

	atomic.StoreInt32(&authoritativeAllowed, 0)
	cache.RevokeSubject("alice")

	allowed, err = authorizer.Allow(context.Background(), request)
	if err != nil || allowed {
		t.Fatalf("post-revocation Allow = (%t, %v), want (false, nil)", allowed, err)
	}
	allowed, err = authorizer.Allow(context.Background(), request)
	if err != nil || allowed {
		t.Fatalf("cached post-revocation Allow = (%t, %v), want (false, nil)", allowed, err)
	}
}

func TestAuthorizerRejectsContextCancellation(t *testing.T) {
	cache := NewCache(10)
	authorizer := NewAuthorizer(cache, DeciderFunc(func(context.Context, Request) (bool, error) {
		t.Fatal("decider must not be called after context cancellation")
		return true, nil
	}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := authorizer.Allow(ctx, Request{Key: "k"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Allow error = %v, want context.Canceled", err)
	}
}
