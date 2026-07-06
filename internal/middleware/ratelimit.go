package middleware

import (
	"net/http"
	"sync"
	"time"
)

// bucket is a simple fixed-window token bucket for one caller.
type bucket struct {
	mu           sync.Mutex
	tokens       int
	max          int
	windowStart  time.Time
	windowLength time.Duration
}

func (b *bucket) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	if now.Sub(b.windowStart) >= b.windowLength {
		// Window elapsed: refill.
		b.windowStart = now
		b.tokens = b.max
	}
	if b.tokens <= 0 {
		return false
	}
	b.tokens--
	return true
}

// RateLimiter tracks one bucket per caller (keyed by API key). It is safe
// for concurrent use across goroutines/requests.
type RateLimiter struct {
	mu             sync.Mutex
	buckets        map[string]*bucket
	perMinuteLimit int
}

// NewRateLimiter creates a limiter allowing perMinuteLimit requests per
// caller per rolling one-minute window.
func NewRateLimiter(perMinuteLimit int) *RateLimiter {
	return &RateLimiter{
		buckets:        make(map[string]*bucket),
		perMinuteLimit: perMinuteLimit,
	}
}

func (rl *RateLimiter) bucketFor(key string) *bucket {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, ok := rl.buckets[key]
	if !ok {
		b = &bucket{
			tokens:       rl.perMinuteLimit,
			max:          rl.perMinuteLimit,
			windowStart:  time.Now(),
			windowLength: time.Minute,
		}
		rl.buckets[key] = b
	}
	return b
}

// Limit rate-limits requests keyed by the caller's raw API key header.
// Unauthenticated requests (no key) are limited by remote IP instead, so
// the auth middleware downstream still gets a chance to reject them
// cleanly rather than the rate limiter silently eating the request.
func (rl *RateLimiter) Limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-API-Key")
		if key == "" {
			key = "anon:" + r.RemoteAddr
		}

		b := rl.bucketFor(key)
		if !b.allow() {
			writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded, try again shortly")
			return
		}

		next.ServeHTTP(w, r)
	})
}
