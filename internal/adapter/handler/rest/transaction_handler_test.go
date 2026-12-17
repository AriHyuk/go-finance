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

type MockTransactionService struct {
	mock.Mock
}

func (m *MockTransactionService) Create(ctx context.Context, userID uuid.UUID, req domain.CreateTransactionRequest) (*domain.TransactionResponse, error) {
	args := m.Called(ctx, userID, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.TransactionResponse), args.Error(1)
}

func (m *MockTransactionService) GetByID(ctx context.Context, userID, txID uuid.UUID) (*domain.TransactionResponse, error) {
	args := m.Called(ctx, userID, txID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.TransactionResponse), args.Error(1)
}

func (m *MockTransactionService) List(ctx context.Context, userID uuid.UUID, filter domain.TransactionFilter) (*domain.TransactionListResponse, error) {
	args := m.Called(ctx, userID, filter)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.TransactionListResponse), args.Error(1)
}

func (m *MockTransactionService) Update(ctx context.Context, userID, txID uuid.UUID, req domain.UpdateTransactionRequest) (*domain.TransactionResponse, error) {
	args := m.Called(ctx, userID, txID, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.TransactionResponse), args.Error(1)
}

func (m *MockTransactionService) Delete(ctx context.Context, userID, txID uuid.UUID) error {
	args := m.Called(ctx, userID, txID)
	return args.Error(0)
}

func setupTransactionTestRouter(handler *rest.TransactionHandler, userID uuid.UUID) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if userID != uuid.Nil {
		r.Use(func(c *gin.Context) {
			c.Set("user_id", userID)
			c.Next()
		})
	}
	g := r.Group("/api/transactions")
	{
		g.POST("", handler.Create)
		g.GET("", handler.List)
		g.GET("/:id", handler.GetByID)
		g.PATCH("/:id", handler.Update)
		g.DELETE("/:id", handler.Delete)
	}
	return r
}

func TestTransactionHandler(t *testing.T) {
	userID := uuid.New()
	txID := uuid.New()
	walletID := uuid.New()
	catID := uuid.New()

	t.Run("creates transaction - 201 Created and maps 422 insufficient balance", func(t *testing.T) {
		mockSvc := new(MockTransactionService)
		router := setupTransactionTestRouter(rest.NewTransactionHandler(mockSvc, newDiscardLogger()), userID)

		expected := &domain.TransactionResponse{
			ID: txID, WalletID: walletID, CategoryID: &catID, Type: "expense", Amount: 50000, Description: "Lunch", OccurredAt: time.Now(),
		}
		mockSvc.On("Create", mock.Anything, userID, mock.Anything).Return(expected, nil).Once()

		body, _ := json.Marshal(domain.CreateTransactionRequest{
			WalletID: walletID, CategoryID: &catID, Type: "expense", Amount: 50000, Description: "Lunch",
		})
		w1 := httptest.NewRecorder()
		req1 := httptest.NewRequest("POST", "/api/transactions", bytes.NewBuffer(body))
		req1.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w1, req1)
		assert.Equal(t, http.StatusCreated, w1.Code)
		assert.Contains(t, w1.Body.String(), "Lunch")

		mockSvc.On("Create", mock.Anything, userID, mock.Anything).Return(nil, domain.ErrInsufficientBalance).Once()
		w2 := httptest.NewRecorder()
		req2 := httptest.NewRequest("POST", "/api/transactions", bytes.NewBuffer(body))
		req2.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w2, req2)
		assert.Equal(t, http.StatusUnprocessableEntity, w2.Code)
		assert.Contains(t, w2.Body.String(), "insufficient_balance")
	})

	t.Run("maps business errors cleanly", func(t *testing.T) {
		mockSvc := new(MockTransactionService)
		router := setupTransactionTestRouter(rest.NewTransactionHandler(mockSvc, newDiscardLogger()), userID)

		cases := []struct {
			err        error
			wantStatus int
			wantCode   string
		}{
			{domain.ErrSameWalletTransfer, http.StatusBadRequest, "same_wallet_transfer"},
			{domain.ErrCurrencyMismatch, http.StatusBadRequest, "currency_mismatch"},
			{domain.ErrCategoryTypeMismatch, http.StatusBadRequest, "category_type_mismatch"},
			{domain.ErrWalletNotFound, http.StatusNotFound, "wallet_not_found"},
			{domain.ErrCategoryNotFound, http.StatusNotFound, "category_not_found"},
			{errors.New("unexpected"), http.StatusInternalServerError, "internal_error"},
		}

		body, _ := json.Marshal(domain.CreateTransactionRequest{WalletID: walletID, CategoryID: &catID, Type: "expense", Amount: 100})
		for _, tc := range cases {
			mockSvc.On("Create", mock.Anything, userID, mock.Anything).Return(nil, tc.err).Once()
			w := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/api/transactions", bytes.NewBuffer(body))
			req.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(w, req)
			assert.Equal(t, tc.wantStatus, w.Code)
			assert.Contains(t, w.Body.String(), tc.wantCode)
		}
	})

	t.Run("lists transactions with filters and validates bad query params", func(t *testing.T) {
		mockSvc := new(MockTransactionService)
		router := setupTransactionTestRouter(rest.NewTransactionHandler(mockSvc, newDiscardLogger()), userID)

		mockSvc.On("List", mock.Anything, userID, mock.MatchedBy(func(f domain.TransactionFilter) bool {
			return f.Type == "expense" && f.Page == 2 && f.Limit == 10 && f.StartDate != nil && f.EndDate != nil
		})).Return(&domain.TransactionListResponse{
			Transactions: []domain.TransactionResponse{},
			Meta:         domain.PaginationMeta{Page: 2, Limit: 10, Total: 0},
		}, nil)

		w1 := httptest.NewRecorder()
		router.ServeHTTP(w1, httptest.NewRequest("GET", "/api/transactions?type=expense&page=2&limit=10&start_date=2026-12-01&end_date=2026-12-17", nil))
		assert.Equal(t, http.StatusOK, w1.Code)

		for _, badPath := range []string{
			"/api/transactions?wallet_id=bad",
			"/api/transactions?start_date=not-a-date",
			"/api/transactions?page=abc",
		} {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest("GET", badPath, nil))
			assert.Equal(t, http.StatusBadRequest, w.Code, badPath)
		}
	})

	t.Run("gets, updates, and deletes transaction", func(t *testing.T) {
		mockSvc := new(MockTransactionService)
		router := setupTransactionTestRouter(rest.NewTransactionHandler(mockSvc, newDiscardLogger()), userID)

		mockSvc.On("GetByID", mock.Anything, userID, txID).Return(&domain.TransactionResponse{ID: txID}, nil)
		w1 := httptest.NewRecorder()
		router.ServeHTTP(w1, httptest.NewRequest("GET", "/api/transactions/"+txID.String(), nil))
		assert.Equal(t, http.StatusOK, w1.Code)

		mockSvc.On("Update", mock.Anything, userID, txID, mock.Anything).Return(&domain.TransactionResponse{ID: txID, Description: "Updated"}, nil)
		w2 := httptest.NewRecorder()
		req2 := httptest.NewRequest("PATCH", "/api/transactions/"+txID.String(), bytes.NewBufferString(`{"description":"Updated"}`))
		req2.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w2, req2)
		assert.Equal(t, http.StatusOK, w2.Code)

		mockSvc.On("Delete", mock.Anything, userID, txID).Return(nil)
		w3 := httptest.NewRecorder()
		router.ServeHTTP(w3, httptest.NewRequest("DELETE", "/api/transactions/"+txID.String(), nil))
		assert.Equal(t, http.StatusNoContent, w3.Code)
	})
}
