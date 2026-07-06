// Package cache provides a minimal thread-safe in-memory TTL cache.
// Threat intel providers (VirusTotal especially) have tight rate limits,
// so repeated lookups of the same IOC within a short window are served
// from here instead of hitting upstream again.
//
// This is intentionally in-process rather than Redis: it keeps the
// service a single dependency-free binary. For a multi-instance
// deployment, swap this for a Redis-backed implementation behind the
// same Cache interface.
package cache

import (
	"sync"
	"time"
)

type entry struct {
	value     any
	expiresAt time.Time
}

// Cache is a generic, thread-safe TTL cache.
type Cache struct {
	mu   sync.RWMutex
	data map[string]entry
	ttl  time.Duration
}

// New creates a Cache where every entry expires after ttl.
func New(ttl time.Duration) *Cache {
	c := &Cache{
		data: make(map[string]entry),
		ttl:  ttl,
	}
	go c.sweeper()
	return c
}

// Get returns the cached value for key, if present and not expired.
func (c *Cache) Get(key string) (any, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	e, ok := c.data[key]
	if !ok || time.Now().After(e.expiresAt) {
		return nil, false
	}
	return e.value, true
}

// Set stores value under key with the cache's configured TTL.
func (c *Cache) Set(key string, value any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data[key] = entry{value: value, expiresAt: time.Now().Add(c.ttl)}
}

// sweeper periodically evicts expired entries so the map doesn't grow
// unbounded over a long-running process.
func (c *Cache) sweeper() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		c.mu.Lock()
		for k, e := range c.data {
			if now.After(e.expiresAt) {
				delete(c.data, k)
			}
		}
		c.mu.Unlock()
	}
}
