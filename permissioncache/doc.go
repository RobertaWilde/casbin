// Package permissioncache provides a bounded and concurrency-safe decision
// cache with explicit permission invalidation.
//
// The cache is intended to sit directly in an authorization path. Its fast
// read path uses sync.Map and never takes the mutation lock. Every invalidation
// advances a barrier, and decisions computed by an in-flight authorization are
// rejected when they are written after that barrier. This prevents a revocation
// from being repopulated by a concurrent cache fill.
package permissioncache
