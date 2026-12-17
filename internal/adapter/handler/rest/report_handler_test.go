package rest_test

import (
	"context"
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

type MockReportService struct {
	mock.Mock
}

func (m *MockReportService) GetSummary(ctx context.Context, userID uuid.UUID, startDate, endDate *time.Time, currency string) (*domain.SummaryReportResponse, error) {
	args := m.Called(ctx, userID, startDate, endDate, currency)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.SummaryReportResponse), args.Error(1)
}

func (m *MockReportService) GetMonthly(ctx context.Context, userID uuid.UUID, year int, currency string) (*domain.MonthlyReportResponse, error) {
	args := m.Called(ctx, userID, year, currency)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.MonthlyReportResponse), args.Error(1)
}

func setupReportTestRouter(handler *rest.ReportHandler, userID uuid.UUID) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if userID != uuid.Nil {
		r.Use(func(c *gin.Context) {
			c.Set("user_id", userID)
			c.Next()
		})
	}
	g := r.Group("/api/reports")
	{
		g.GET("/summary", handler.Summary)
		g.GET("/monthly", handler.Monthly)
	}
	return r
}

func TestReportHandler(t *testing.T) {
	userID := uuid.New()

	t.Run("summary returns 200 and validates date query", func(t *testing.T) {
		mockSvc := new(MockReportService)
		router := setupReportTestRouter(rest.NewReportHandler(mockSvc, newDiscardLogger()), userID)

		mockSvc.On("GetSummary", mock.Anything, userID, mock.AnythingOfType("*time.Time"), mock.AnythingOfType("*time.Time"), "IDR").Return(&domain.SummaryReportResponse{
			BalancesByCurrency: []domain.CurrencyBalance{{Currency: "IDR", TotalBalance: 1000000, WalletCount: 1}},
			CashflowByCurrency: []domain.CurrencyCashflow{{Currency: "IDR", TotalIncome: 500000, TotalExpense: 100000, NetCashflow: 400000}},
			CategoryBreakdown:  []domain.CategoryBreakdown{},
		}, nil)

		w1 := httptest.NewRecorder()
		router.ServeHTTP(w1, httptest.NewRequest("GET", "/api/reports/summary?start_date=2026-12-01&end_date=2026-12-17&currency=IDR", nil))
		assert.Equal(t, http.StatusOK, w1.Code)
		assert.Contains(t, w1.Body.String(), `"net_cashflow":400000`)

		w2 := httptest.NewRecorder()
		router.ServeHTTP(w2, httptest.NewRequest("GET", "/api/reports/summary?start_date=bad-date", nil))
		assert.Equal(t, http.StatusBadRequest, w2.Code)
	})

	t.Run("monthly returns 200, 400 on bad year, and 500 on service error", func(t *testing.T) {
		mockSvc := new(MockReportService)
		router := setupReportTestRouter(rest.NewReportHandler(mockSvc, newDiscardLogger()), userID)

		mockSvc.On("GetMonthly", mock.Anything, userID, 2026, "IDR").Return(&domain.MonthlyReportResponse{
			Year:     2026,
			Currency: "IDR",
			Months:   []domain.MonthlyCashflowPoint{{Month: 12, Currency: "IDR", TotalIncome: 500000, TotalExpense: 100000, NetCashflow: 400000}},
		}, nil).Once()

		w1 := httptest.NewRecorder()
		router.ServeHTTP(w1, httptest.NewRequest("GET", "/api/reports/monthly?year=2026&currency=IDR", nil))
		assert.Equal(t, http.StatusOK, w1.Code)
		assert.Contains(t, w1.Body.String(), `"month":12`)

		w2 := httptest.NewRecorder()
		router.ServeHTTP(w2, httptest.NewRequest("GET", "/api/reports/monthly?year=abc", nil))
		assert.Equal(t, http.StatusBadRequest, w2.Code)

		mockSvc.On("GetMonthly", mock.Anything, userID, 0, "").Return(nil, errors.New("db failure")).Once()
		w3 := httptest.NewRecorder()
		router.ServeHTTP(w3, httptest.NewRequest("GET", "/api/reports/monthly", nil))
		assert.Equal(t, http.StatusInternalServerError, w3.Code)
	})
}
