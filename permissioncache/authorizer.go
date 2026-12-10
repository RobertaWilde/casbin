package permissioncache

import (
	"context"
	"errors"
	"time"
)

// Request is one authorization decision request. Params are passed unchanged to
// the authoritative Decider and may be used to build the cache key.
type Request struct {
	// Subject is the primary account ID used for subject-tag invalidation.
	Subject string
	// Key overrides key derivation when non-empty.
	Key string
	// Tags are additional invalidation tags, such as current role IDs.
	Tags []string
	// Params are the authorization engine parameters, e.g. sub, object, action.
	Params []interface{}
}

// Decider evaluates a cache miss against the authoritative policy engine.
type Decider interface {
	Decide(context.Context, Request) (bool, error)
}

// DeciderFunc adapts a function to a Decider.
type DeciderFunc func(context.Context, Request) (bool, error)

// Decide implements Decider.
func (decide DeciderFunc) Decide(ctx context.Context, request Request) (bool, error) {
	return decide(ctx, request)
}

// KeyFunc derives a stable cache key from a request.
type KeyFunc func(Request) string

// TagFunc derives invalidation tags from a request.
type TagFunc func(Request) []string

// Authorizer is the cache-aside authorization entry point used by request
// handlers. It coordinates lookup, authoritative evaluation, and barrier-safe
// population.
type Authorizer struct {
	cache   *Cache
	decider Decider
	keyFunc KeyFunc
	tagFunc TagFunc
	ttl     time.Duration
}

// AuthorizerOption configures an Authorizer.
type AuthorizerOption func(*Authorizer)

// WithAuthorizerKeyFunc sets the cache key derivation function.
func WithAuthorizerKeyFunc(keyFunc KeyFunc) AuthorizerOption {
	return func(authorizer *Authorizer) {
		if keyFunc != nil {
			authorizer.keyFunc = keyFunc
		}
	}
}

// WithAuthorizerTagFunc sets the invalidation tag derivation function.
func WithAuthorizerTagFunc(tagFunc TagFunc) AuthorizerOption {
	return func(authorizer *Authorizer) {
		if tagFunc != nil {
			authorizer.tagFunc = tagFunc
		}
	}
}

// WithAuthorizerTTL sets an optional positive TTL for newly cached decisions.
func WithAuthorizerTTL(ttl time.Duration) AuthorizerOption {
	return func(authorizer *Authorizer) {
		authorizer.ttl = ttl
	}
}

// NewAuthorizer creates an Authorizer backed by cache and decider.
func NewAuthorizer(cache *Cache, decider Decider, options ...AuthorizerOption) *Authorizer {
	authorizer := &Authorizer{
		cache:   cache,
		decider: decider,
		keyFunc: DefaultKeyFunc,
		tagFunc: DefaultTagFunc,
	}
	for _, option := range options {
		option(authorizer)
	}
	return authorizer
}

// DefaultKeyFunc uses Request.Key when present and otherwise encodes Params.
func DefaultKeyFunc(request Request) string {
	if request.Key != "" {
		return request.Key
	}
	key, ok := EncodeKey(request.Params...)
	if !ok {
		return ""
	}
	return key
}

// DefaultTagFunc tags the request Subject, or the first string parameter, plus
// explicitly supplied tags.
func DefaultTagFunc(request Request) []string {
	tags := make([]string, 0, len(request.Tags)+1)
	subject := request.Subject
	if subject == "" && len(request.Params) > 0 {
		if value, ok := request.Params[0].(string); ok {
			subject = value
		}
	}
	if subject != "" {
		tags = append(tags, SubjectTag(subject))
	}
	tags = append(tags, request.Tags...)
	return tags
}

// Allow returns the cached decision when available; otherwise it evaluates the
// authoritative decider and stores the result only if no invalidation occurred
// during evaluation.
func (a *Authorizer) Allow(ctx context.Context, request Request) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key := a.keyFunc(request)
	if key == "" {
		return false, ErrEmptyKey
	}

	if allowed, err := a.cache.Get(key); err == nil {
		return allowed, nil
	} else if !errors.Is(err, ErrNoSuchKey) {
		return false, err
	}

	barrier := a.cache.BeginBarrier()
	allowed, err := a.decider.Decide(ctx, request)
	if err != nil {
		return false, err
	}

	if _, err := a.cache.StoreChecked(key, allowed, a.tagFunc(request), a.ttl, barrier); err != nil && !errors.Is(err, ErrStaleStore) {
		return false, err
	}
	return allowed, nil
}
