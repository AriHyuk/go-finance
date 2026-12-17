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
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

type MockWalletService struct {
	mock.Mock
}

func (m *MockWalletService) Create(ctx context.Context, userID uuid.UUID, req domain.CreateWalletRequest) (*domain.WalletResponse, error) {
	args := m.Called(ctx, userID, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.WalletResponse), args.Error(1)
}

func (m *MockWalletService) GetByID(ctx context.Context, userID, walletID uuid.UUID) (*domain.WalletResponse, error) {
	args := m.Called(ctx, userID, walletID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.WalletResponse), args.Error(1)
}

func (m *MockWalletService) List(ctx context.Context, userID uuid.UUID) ([]domain.WalletResponse, error) {
	args := m.Called(ctx, userID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]domain.WalletResponse), args.Error(1)
}

func (m *MockWalletService) Update(ctx context.Context, userID, walletID uuid.UUID, req domain.UpdateWalletRequest) (*domain.WalletResponse, error) {
	args := m.Called(ctx, userID, walletID, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.WalletResponse), args.Error(1)
}

func (m *MockWalletService) Delete(ctx context.Context, userID, walletID uuid.UUID) error {
	args := m.Called(ctx, userID, walletID)
	return args.Error(0)
}

func setupWalletTestRouter(handler *rest.WalletHandler, userID uuid.UUID) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if userID != uuid.Nil {
		r.Use(func(c *gin.Context) {
			c.Set("user_id", userID)
			c.Next()
		})
	}
	g := r.Group("/api/wallets")
	{
		g.POST("", handler.Create)
		g.GET("", handler.List)
		g.GET("/:id", handler.GetByID)
		g.PATCH("/:id", handler.Update)
		g.DELETE("/:id", handler.Delete)
	}
	return r
}

func TestWalletHandler(t *testing.T) {
	userID := uuid.New()
	walletID := uuid.New()

	t.Run("creates wallet - 201 Created", func(t *testing.T) {
		mockSvc := new(MockWalletService)
		router := setupWalletTestRouter(rest.NewWalletHandler(mockSvc, newDiscardLogger()), userID)

		expected := &domain.WalletResponse{
			ID: walletID, Name: "BCA", Type: "bank", Currency: "IDR", Balance: 100000, CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
		mockSvc.On("Create", mock.Anything, userID, mock.Anything).Return(expected, nil)

		body, _ := json.Marshal(domain.CreateWalletRequest{Name: "BCA", Type: "bank", InitialBalance: 100000})
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/wallets", bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusCreated, w.Code)
		assert.Contains(t, w.Body.String(), "BCA")
	})

	t.Run("returns 409 on duplicate wallet name", func(t *testing.T) {
		mockSvc := new(MockWalletService)
		router := setupWalletTestRouter(rest.NewWalletHandler(mockSvc, newDiscardLogger()), userID)
		mockSvc.On("Create", mock.Anything, userID, mock.Anything).Return(nil, domain.ErrDuplicateWalletName)

		body, _ := json.Marshal(domain.CreateWalletRequest{Name: "BCA", Type: "bank"})
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/wallets", bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusConflict, w.Code)
		assert.Contains(t, w.Body.String(), "duplicate_wallet")
	})

	t.Run("lists wallets - 200 OK", func(t *testing.T) {
		mockSvc := new(MockWalletService)
		router := setupWalletTestRouter(rest.NewWalletHandler(mockSvc, newDiscardLogger()), userID)
		mockSvc.On("List", mock.Anything, userID).Return([]domain.WalletResponse{{ID: walletID, Name: "Cash"}}, nil)

		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/api/wallets", nil)
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), `"wallets"`)
		assert.Contains(t, w.Body.String(), "Cash")
	})

	t.Run("returns 400 on invalid UUID and 404 on missing wallet", func(t *testing.T) {
		mockSvc := new(MockWalletService)
		router := setupWalletTestRouter(rest.NewWalletHandler(mockSvc, newDiscardLogger()), userID)

		w1 := httptest.NewRecorder()
		router.ServeHTTP(w1, httptest.NewRequest("GET", "/api/wallets/not-a-uuid", nil))
		assert.Equal(t, http.StatusBadRequest, w1.Code)

		mockSvc.On("GetByID", mock.Anything, userID, walletID).Return(nil, domain.ErrWalletNotFound)
		w2 := httptest.NewRecorder()
		router.ServeHTTP(w2, httptest.NewRequest("GET", "/api/wallets/"+walletID.String(), nil))
		assert.Equal(t, http.StatusNotFound, w2.Code)
	})

	t.Run("updates wallet - 200 OK", func(t *testing.T) {
		mockSvc := new(MockWalletService)
		router := setupWalletTestRouter(rest.NewWalletHandler(mockSvc, newDiscardLogger()), userID)
		mockSvc.On("Update", mock.Anything, userID, walletID, mock.Anything).Return(&domain.WalletResponse{ID: walletID, Name: "Mandiri"}, nil)

		body := []byte(`{"name":"Mandiri"}`)
		w := httptest.NewRecorder()
		req := httptest.NewRequest("PATCH", "/api/wallets/"+walletID.String(), bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "Mandiri")
	})

	t.Run("deletes wallet - 204 No Content and 409 In Use and 500", func(t *testing.T) {
		mockSvc := new(MockWalletService)
		router := setupWalletTestRouter(rest.NewWalletHandler(mockSvc, newDiscardLogger()), userID)

		mockSvc.On("Delete", mock.Anything, userID, walletID).Return(nil).Once()
		w1 := httptest.NewRecorder()
		router.ServeHTTP(w1, httptest.NewRequest("DELETE", "/api/wallets/"+walletID.String(), nil))
		assert.Equal(t, http.StatusNoContent, w1.Code)

		mockSvc.On("Delete", mock.Anything, userID, walletID).Return(domain.ErrWalletInUse).Once()
		w2 := httptest.NewRecorder()
		router.ServeHTTP(w2, httptest.NewRequest("DELETE", "/api/wallets/"+walletID.String(), nil))
		assert.Equal(t, http.StatusConflict, w2.Code)

		mockSvc.On("Delete", mock.Anything, userID, walletID).Return(errors.New("db error")).Once()
		w3 := httptest.NewRecorder()
		router.ServeHTTP(w3, httptest.NewRequest("DELETE", "/api/wallets/"+walletID.String(), nil))
		assert.Equal(t, http.StatusInternalServerError, w3.Code)
	})
}
