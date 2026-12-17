package middleware

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	defaultRateLimitRPM   = 10
	defaultRateLimitBurst = 5
	defaultBucketTTL      = 15 * time.Minute
	cleanupSweepThreshold = 256
)

// RateLimiterConfig configures an in-memory per-IP token bucket rate limiter.
type RateLimiterConfig struct {
	RequestsPerMinute int
	Burst             int
	EntryTTL          time.Duration
	Now               func() time.Time
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

type ipRateLimiter struct {
	mu         sync.Mutex
	buckets    map[string]*tokenBucket
	refillRate float64
	burst      float64
	ttl        time.Duration
	now        func() time.Time
	calls      int
}

func newIPRateLimiter(cfg RateLimiterConfig) *ipRateLimiter {
	rpm := cfg.RequestsPerMinute
	if rpm <= 0 {
		rpm = defaultRateLimitRPM
	}
	burst := cfg.Burst
	if burst <= 0 {
		burst = defaultRateLimitBurst
	}
	ttl := cfg.EntryTTL
	if ttl <= 0 {
		ttl = defaultBucketTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &ipRateLimiter{
		buckets:    make(map[string]*tokenBucket),
		refillRate: float64(rpm) / 60.0,
		burst:      float64(burst),
		ttl:        ttl,
		now:        nowFn,
	}
}

func (l *ipRateLimiter) allow(key string) (bool, int) {
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	l.calls++
	if l.calls >= cleanupSweepThreshold {
		l.evictStaleLocked(now)
		l.calls = 0
	}

	b, exists := l.buckets[key]
	if !exists {
		l.buckets[key] = &tokenBucket{
			tokens:     l.burst - 1.0,
			lastRefill: now,
			lastSeen:   now,
		}
		return true, 0
	}

	if elapsed := now.Sub(b.lastRefill).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.refillRate)
		b.lastRefill = now
	}
	b.lastSeen = now

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}

	retryAfter := int(math.Ceil((1.0 - b.tokens) / l.refillRate))
	if retryAfter < 1 {
		retryAfter = 1
	}
	return false, retryAfter
}

func (l *ipRateLimiter) evictStaleLocked(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.lastSeen) > l.ttl {
			delete(l.buckets, k)
		}
	}
}

// RateLimit returns a Gin middleware enforcing per-IP token-bucket rate limiting.
func RateLimit(cfg RateLimiterConfig) gin.HandlerFunc {
	limiter := newIPRateLimiter(cfg)

	return func(c *gin.Context) {
		allowed, retryAfter := limiter.allow(c.ClientIP())
		if !allowed {
			c.Header("Retry-After", strconv.Itoa(retryAfter))
			c.AbortWithStatusJSON(http.StatusTooManyRequests, ErrorResponse{
				Error:   "rate_limit_exceeded",
				Message: "Too many requests. Please try again later.",
			})
			return
		}
		c.Next()
	}
}
