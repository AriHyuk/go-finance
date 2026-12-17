package middleware_test

import (
	"go-finance/internal/middleware"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func setupRateLimitRouter(cfg middleware.RateLimiterConfig) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.Use(middleware.RateLimit(cfg))
	r.POST("/login", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	return r
}

func TestRateLimit_BurstAndRefill(t *testing.T) {
	var mu sync.Mutex
	currentTime := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	router := setupRateLimitRouter(middleware.RateLimiterConfig{
		RequestsPerMinute: 6, // 0.1 tokens/sec -> 1 token every 10s
		Burst:             3,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return currentTime
		},
	})

	doReq := func(remoteAddr string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/login", nil)
		req.RemoteAddr = remoteAddr
		router.ServeHTTP(w, req)
		return w
	}

	// 3 requests succeed within burst
	for i := 0; i < 3; i++ {
		w := doReq("198.51.100.10:1234")
		assert.Equal(t, http.StatusOK, w.Code)
	}

	// 4th request from same IP rejected with 429 + Retry-After
	w4 := doReq("198.51.100.10:1234")
	assert.Equal(t, http.StatusTooManyRequests, w4.Code)
	assert.NotEmpty(t, w4.Header().Get("Retry-After"))
	assert.Contains(t, w4.Body.String(), "rate_limit_exceeded")

	// Different IP is unaffected
	wOther := doReq("198.51.100.20:5678")
	assert.Equal(t, http.StatusOK, wOther.Code)

	// Advance clock by 10s -> 1 token refills
	mu.Lock()
	currentTime = currentTime.Add(10 * time.Second)
	mu.Unlock()

	wAfterRefill := doReq("198.51.100.10:1234")
	assert.Equal(t, http.StatusOK, wAfterRefill.Code)
}

func TestRateLimit_IgnoresSpoofedForwardedForWhenProxiesUntrusted(t *testing.T) {
	router := setupRateLimitRouter(middleware.RateLimiterConfig{
		RequestsPerMinute: 1,
		Burst:             1,
	})

	req1 := httptest.NewRequest("POST", "/login", nil)
	req1.RemoteAddr = "203.0.113.5:1111"
	req1.Header.Set("X-Forwarded-For", "10.0.0.1")
	w1 := httptest.NewRecorder()
	router.ServeHTTP(w1, req1)
	assert.Equal(t, http.StatusOK, w1.Code)

	// Attacker changes X-Forwarded-For header but same RemoteAddr
	req2 := httptest.NewRequest("POST", "/login", nil)
	req2.RemoteAddr = "203.0.113.5:2222"
	req2.Header.Set("X-Forwarded-For", "10.0.0.2")
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, req2)
	assert.Equal(t, http.StatusTooManyRequests, w2.Code)
}
