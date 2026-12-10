package permissioncache

import (
	"errors"
	"testing"
	"time"
)

func signedNotice(secret []byte, notice Notice) Notice {
	notice.Signature = SignNotice(secret, notice)
	return notice
}

func TestHandleNoticeRejectsForgedAndObserves(t *testing.T) {
	secret := []byte("notice-signing-secret")
	cache := NewCache(10,
		WithNoticeValidator(NewHMACNoticeValidator(secret, "control-plane")),
		WithRejectionBuffer(10),
	)
	if err := cache.SetWithTags("keep", true, []string{SubjectTag("alice")}, 0); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		notice Notice
	}{
		{
			name: "missing signature",
			notice: Notice{
				ID:        "forged-missing-signature",
				Source:    "control-plane",
				Scope:     ScopeSubject,
				Subject:   "alice",
				Revision:  1,
				Timestamp: time.Unix(1_700_000_000, 0),
			},
		},
		{
			name: "bad signature",
			notice: signedNotice([]byte("wrong-secret"), Notice{
				ID:        "forged-bad-signature",
				Source:    "control-plane",
				Scope:     ScopeAll,
				Revision:  2,
				Timestamp: time.Unix(1_700_000_001, 0),
			}),
		},
		{
			name: "untrusted source",
			notice: signedNotice(secret, Notice{
				ID:        "forged-source",
				Source:    "attacker",
				Scope:     ScopeAll,
				Revision:  3,
				Timestamp: time.Unix(1_700_000_002, 0),
			}),
		},
		{
			name: "unknown scope",
			notice: signedNotice(secret, Notice{
				ID:        "forged-scope",
				Source:    "control-plane",
				Scope:     Scope("destroy-cache"),
				Revision:  4,
				Timestamp: time.Unix(1_700_000_003, 0),
			}),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := cache.Stats().RejectedNotices
			err := cache.HandleNotice(tc.notice)
			if !errors.Is(err, ErrInvalidNotice) {
				t.Fatalf("HandleNotice() error = %v, want ErrInvalidNotice", err)
			}
			if got := cache.Stats().RejectedNotices; got != before+1 {
				t.Fatalf("RejectedNotices = %d, want %d", got, before+1)
			}
		})
	}

	if records := cache.Rejections(); len(records) != len(tests) {
		t.Fatalf("Rejections() len = %d, want %d", len(records), len(tests))
	}
	mustGet(t, cache, "keep", true)
	if stats := cache.Stats(); stats.NoticesAccepted != 0 {
		t.Fatalf("NoticesAccepted = %d, want 0 after forged notices", stats.NoticesAccepted)
	}
}

func TestHandleNoticeWithoutValidatorFailsClosed(t *testing.T) {
	cache := NewCache(10)
	err := cache.HandleNotice(Notice{ID: "unauthenticated", Scope: ScopeAll})
	if !errors.Is(err, ErrNoticeValidatorRequired) {
		t.Fatalf("HandleNotice() error = %v, want ErrNoticeValidatorRequired", err)
	}
	if cache.Stats().RejectedNotices != 1 {
		t.Fatal("unauthenticated notice was not counted as rejected")
	}
}

func TestHandleNoticeValidatorPanicIsRecovered(t *testing.T) {
	cache := NewCache(10, WithNoticeValidator(func(Notice) error {
		panic("validator boom")
	}))
	err := cache.HandleNotice(Notice{ID: "panic-notice", Scope: ScopeAll})
	if err == nil {
		t.Fatal("expected recovered validator panic to be returned as rejection")
	}
	if cache.Stats().RejectedNotices != 1 {
		t.Fatalf("RejectedNotices = %d, want 1", cache.Stats().RejectedNotices)
	}
}

func TestHandleOutOfOrderNoticesAppliesIdempotently(t *testing.T) {
	secret := []byte("ordering-secret")
	cache := NewCache(100, WithNoticeValidator(NewHMACNoticeValidator(secret, "control-plane")))

	if err := cache.SetWithTags("alice-decision", true, []string{SubjectTag("alice")}, 0); err != nil {
		t.Fatal(err)
	}
	if err := cache.SetWithTags("bob-decision", true, []string{SubjectTag("bob"), RoleTag("admin")}, 0); err != nil {
		t.Fatal(err)
	}

	newer := signedNotice(secret, Notice{
		ID:        "notice-rev-2",
		Source:    "control-plane",
		Scope:     ScopeRole,
		Role:      "admin",
		Subjects:  []string{"bob"},
		Revision:  2,
		Sequence:  2,
		Timestamp: time.Unix(1_700_000_002, 0),
	})
	older := signedNotice(secret, Notice{
		ID:        "notice-rev-1",
		Source:    "control-plane",
		Scope:     ScopeSubject,
		Subject:   "alice",
		Revision:  1,
		Sequence:  1,
		Timestamp: time.Unix(1_700_000_001, 0),
	})

	if err := cache.HandleNotice(newer); err != nil {
		t.Fatalf("newer notice: %v", err)
	}
	if err := cache.HandleNotice(older); err != nil {
		t.Fatalf("older out-of-order notice should be applied safely: %v", err)
	}

	assertMissing(t, cache, "alice-decision")
	assertMissing(t, cache, "bob-decision")
	stats := cache.Stats()
	if stats.OutOfOrderNotices != 1 {
		t.Fatalf("OutOfOrderNotices = %d, want 1", stats.OutOfOrderNotices)
	}
	if stats.NoticesAccepted != 2 {
		t.Fatalf("NoticesAccepted = %d, want 2", stats.NoticesAccepted)
	}

	err := cache.HandleNotice(newer)
	if !errors.Is(err, ErrDuplicateNotice) {
		t.Fatalf("duplicate notice error = %v, want ErrDuplicateNotice", err)
	}
	if cache.Stats().DuplicateNotices != 1 {
		t.Fatalf("DuplicateNotices = %d, want 1", cache.Stats().DuplicateNotices)
	}
}

func TestHMACSignatureTamperingIsDetected(t *testing.T) {
	secret := []byte("hmac-secret")
	notice := Notice{
		ID:        "signed",
		Source:    "control-plane",
		Scope:     ScopeSubject,
		Subject:   "alice",
		Revision:  7,
		Timestamp: time.Unix(1_700_000_123, 0),
	}
	notice.Signature = SignNotice(secret, notice)
	notice.Subject = "mallory"

	validator := NewHMACNoticeValidator(secret, "control-plane")
	if err := validator(notice); !errors.Is(err, ErrInvalidNotice) {
		t.Fatalf("tampered notice validation error = %v, want ErrInvalidNotice", err)
	}
}
