package rest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go-finance/internal/adapter/handler/rest"
	"go-finance/internal/core/domain"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type stubDBPinger struct {
	err error
}

func (s stubDBPinger) Ping(ctx context.Context) error {
	return s.err
}

func newTestRouter(mockService *MockAuthService, db rest.DBPinger) *gin.Engine {
	authHandler := rest.NewAuthHandler(mockService, newDiscardLogger())
	walletHandler := rest.NewWalletHandler(new(MockWalletService), newDiscardLogger())
	categoryHandler := rest.NewCategoryHandler(new(MockCategoryService), newDiscardLogger())
	txHandler := rest.NewTransactionHandler(new(MockTransactionService), newDiscardLogger())
	reportHandler := rest.NewReportHandler(new(MockReportService), newDiscardLogger())

	return rest.NewRouter(rest.RouterDeps{
		AuthHandler:        authHandler,
		WalletHandler:      walletHandler,
		CategoryHandler:    categoryHandler,
		TransactionHandler: txHandler,
		ReportHandler:      reportHandler,
		AuthService:        mockService,
		DB:                 db,
		Log:                newDiscardLogger(),
		IsProduction:       false,
	})
}

func TestRouter_HealthProbes(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("liveness /health returns 200 even when DB is down", func(t *testing.T) {
		mockService := new(MockAuthService)
		router := newTestRouter(mockService, stubDBPinger{err: errors.New("db unreachable")})

		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/health", nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		var body map[string]string
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Equal(t, "ok", body["status"])
	})

	t.Run("readiness /ready and /api/health return 200 when DB is connected", func(t *testing.T) {
		mockService := new(MockAuthService)
		router := newTestRouter(mockService, stubDBPinger{err: nil})

		for _, path := range []string{"/ready", "/api/health"} {
			w := httptest.NewRecorder()
			req := httptest.NewRequest("GET", path, nil)
			router.ServeHTTP(w, req)

			assert.Equal(t, http.StatusOK, w.Code)
			var body map[string]string
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.Equal(t, "ok", body["status"])
			assert.Equal(t, "connected", body["database"])
		}
	})

	t.Run("readiness /ready and /api/health sanitize DB errors on 503", func(t *testing.T) {
		mockService := new(MockAuthService)
		router := newTestRouter(mockService, stubDBPinger{err: errors.New("dial tcp 10.0.0.5:5432: connection refused")})

		for _, path := range []string{"/ready", "/api/health"} {
			w := httptest.NewRecorder()
			req := httptest.NewRequest("GET", path, nil)
			router.ServeHTTP(w, req)

			assert.Equal(t, http.StatusServiceUnavailable, w.Code)
			assert.NotContains(t, w.Body.String(), "10.0.0.5")
			assert.NotContains(t, w.Body.String(), "connection refused")

			var body map[string]string
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.Equal(t, "degraded", body["status"])
			assert.Equal(t, "disconnected", body["database"])
		}
	})

	t.Run("protected routes enforce JWT guard including wallets and categories", func(t *testing.T) {
		mockService := new(MockAuthService)
		router := newTestRouter(mockService, stubDBPinger{err: nil})

		// Without token -> 401 across all protected groups
		for _, tc := range []struct {
			method string
			path   string
		}{
			{"GET", "/api/protected"},
			{"GET", "/api/wallets"},
			{"GET", "/api/categories"},
			{"GET", "/api/transactions"},
			{"GET", "/api/reports/summary"},
			{"GET", "/api/reports/monthly"},
		} {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, nil)
			router.ServeHTTP(w, req)
			assert.Equal(t, http.StatusUnauthorized, w.Code, tc.path)
		}

		// With valid token -> 200
		uid := uuid.New()
		mockService.On("ValidateToken", "good.jwt.token").Return(uid, nil)
		w2 := httptest.NewRecorder()
		req2 := httptest.NewRequest("GET", "/api/protected", nil)
		req2.Header.Set("Authorization", "Bearer good.jwt.token")
		router.ServeHTTP(w2, req2)
		assert.Equal(t, http.StatusOK, w2.Code)
		assert.Contains(t, w2.Body.String(), uid.String())
		mockService.AssertExpectations(t)

		// Invalid token -> 401
		mockService.On("ValidateToken", "bad.token").Return(uuid.Nil, domain.ErrUnauthorized)
		w3 := httptest.NewRecorder()
		req3 := httptest.NewRequest("GET", "/api/protected", nil)
		req3.Header.Set("Authorization", "Bearer bad.token")
		router.ServeHTTP(w3, req3)
		assert.Equal(t, http.StatusUnauthorized, w3.Code)
	})

	t.Run("auth endpoints enforce rate limiting", func(t *testing.T) {
		mockService := new(MockAuthService)
		mockService.On("Login", mock.Anything, mock.Anything).Return(nil, domain.ErrInvalidCredentials)

		router := rest.NewRouter(rest.RouterDeps{
			AuthHandler:        rest.NewAuthHandler(mockService, newDiscardLogger()),
			AuthService:        mockService,
			DB:                 stubDBPinger{err: nil},
			Log:                newDiscardLogger(),
			AuthRateLimitRPM:   6,
			AuthRateLimitBurst: 2,
		})

		body := []byte(`{"email":"test@example.com","password":"wrong"}`)
		for i := 0; i < 2; i++ {
			w := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/api/auth/login", bytes.NewBuffer(body))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = "198.51.100.77:5555"
			router.ServeHTTP(w, req)
			assert.Equal(t, http.StatusUnauthorized, w.Code)
		}

		// 3rd rapid request hits burst limit -> 429 Too Many Requests
		wLimited := httptest.NewRecorder()
		reqLimited := httptest.NewRequest("POST", "/api/auth/login", bytes.NewBuffer(body))
		reqLimited.Header.Set("Content-Type", "application/json")
		reqLimited.RemoteAddr = "198.51.100.77:6666"
		router.ServeHTTP(wLimited, reqLimited)
		assert.Equal(t, http.StatusTooManyRequests, wLimited.Code)
		assert.Contains(t, wLimited.Body.String(), "rate_limit_exceeded")
		assert.NotEmpty(t, wLimited.Header().Get("Retry-After"))
	})
}
