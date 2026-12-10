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

func TestConcurrentAuthorizeThousandWithRevocation(t *testing.T) {
	const concurrentAuths = 1000

	cache := NewCache(4096)
	var authoritativeAllowed int32 = 1
	authorizer := NewAuthorizer(cache, DeciderFunc(func(context.Context, Request) (bool, error) {
		return atomic.LoadInt32(&authoritativeAllowed) == 1, nil
	}))
	request := Request{Subject: "alice", Params: []interface{}{"alice", "data1", "read"}}

	if _, err := authorizer.Allow(context.Background(), request); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var resultsTrue int64
	var unexpectedErrors int64
	for i := 0; i < concurrentAuths; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			allowed, err := authorizer.Allow(context.Background(), request)
			if err != nil {
				atomic.AddInt64(&unexpectedErrors, 1)
				return
			}
			if allowed {
				atomic.AddInt64(&resultsTrue, 1)
			}
		}()
	}

	close(start)
	atomic.StoreInt32(&authoritativeAllowed, 0)
	cache.RevokeSubject("alice")
	wg.Wait()

	if unexpectedErrors != 0 {
		t.Fatalf("unexpected authorization errors: %d", unexpectedErrors)
	}

	for i := 0; i < 100; i++ {
		allowed, err := authorizer.Allow(context.Background(), request)
		if err != nil {
			t.Fatalf("post-revocation authorization %d: %v", i, err)
		}
		if allowed {
			t.Fatal("revoked subject was allowed after invalidation completed")
		}
	}

	if size := cache.Len(); size > 4096 {
		t.Fatalf("cache size %d exceeds hard cap 4096", size)
	}
	t.Logf("concurrent results before/at revocation included %d cached/pre-barrier allow decisions", atomic.LoadInt64(&resultsTrue))
}

func TestConcurrentUpdatesNotificationsAndInvalidations(t *testing.T) {
	secret := []byte("concurrent-notice-secret")
	cache := NewCache(128, WithNoticeValidator(NewHMACNoticeValidator(secret, "control-plane")))

	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				key := fmt.Sprintf("key-%02d-%03d", workerID%8, i%64)
				subject := fmt.Sprintf("user-%02d", i%8)
				if err := cache.SetWithTags(key, i%2 == 0, []string{SubjectTag(subject), RoleTag(fmt.Sprintf("role-%d", i%3))}, 0); err != nil {
					t.Errorf("SetWithTags: %v", err)
					return
				}
				if i%10 == 0 {
					cache.RevokeSubject(subject)
				}
				if i%25 == 0 {
					notice := Notice{
						ID:        fmt.Sprintf("notice-%d-%d", workerID, i),
						Source:    "control-plane",
						Scope:     ScopeBatch,
						Subjects:  []string{subject},
						Revision:  uint64(workerID*1000 + i + 1),
						Timestamp: time.Unix(1_700_000_000+int64(i), 0),
					}
					notice.Signature = SignNotice(secret, notice)
					if err := cache.HandleNotice(notice); err != nil &&
						!errors.Is(err, ErrDuplicateNotice) {
						t.Errorf("HandleNotice: %v", err)
						return
					}
				}
				if size := cache.Len(); size > 128 {
					t.Errorf("cache size %d exceeds cap 128", size)
					return
				}
			}
		}(worker)
	}
	wg.Wait()

	if size := cache.Len(); size > 128 {
		t.Fatalf("final cache size %d exceeds cap 128", size)
	}
	if stats := cache.Stats(); stats.RejectedNotices != 0 {
		t.Fatalf("unexpected rejected notices: %d, records=%+v", stats.RejectedNotices, cache.Rejections())
	}
}
