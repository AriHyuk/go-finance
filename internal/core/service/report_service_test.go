package service_test

import (
	"context"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/service"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

type MockReportRepository struct {
	mock.Mock
}

func (m *MockReportRepository) GetBalancesByCurrency(ctx context.Context, userID uuid.UUID, currency string) ([]domain.CurrencyBalance, error) {
	args := m.Called(ctx, userID, currency)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]domain.CurrencyBalance), args.Error(1)
}

func (m *MockReportRepository) GetCashflowByCurrency(ctx context.Context, userID uuid.UUID, filter domain.ReportSummaryFilter) ([]domain.CurrencyCashflow, error) {
	args := m.Called(ctx, userID, filter)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]domain.CurrencyCashflow), args.Error(1)
}

func (m *MockReportRepository) GetCategoryBreakdown(ctx context.Context, userID uuid.UUID, filter domain.ReportSummaryFilter) ([]domain.CategoryBreakdown, error) {
	args := m.Called(ctx, userID, filter)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]domain.CategoryBreakdown), args.Error(1)
}

func (m *MockReportRepository) GetMonthlyCashflow(ctx context.Context, userID uuid.UUID, filter domain.MonthlyReportFilter) ([]domain.MonthlyCashflowPoint, error) {
	args := m.Called(ctx, userID, filter)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]domain.MonthlyCashflowPoint), args.Error(1)
}

func TestReportService_GetSummary(t *testing.T) {
	userID := uuid.New()
	catID := uuid.New()

	t.Run("aggregates balances, cashflow net calculation, and category breakdown", func(t *testing.T) {
		mockRepo := new(MockReportRepository)
		svc := service.NewReportService(mockRepo)

		mockRepo.On("GetBalancesByCurrency", mock.Anything, userID, "IDR").Return([]domain.CurrencyBalance{
			{Currency: "IDR", TotalBalance: 1350000, WalletCount: 2},
		}, nil)
		mockRepo.On("GetCashflowByCurrency", mock.Anything, userID, mock.MatchedBy(func(f domain.ReportSummaryFilter) bool {
			return f.Currency == "IDR" && !f.StartDate.IsZero() && !f.EndDate.After(f.EndDate)
		})).Return([]domain.CurrencyCashflow{
			{Currency: "IDR", TotalIncome: 500000, TotalExpense: 150000},
		}, nil)
		mockRepo.On("GetCategoryBreakdown", mock.Anything, userID, mock.Anything).Return([]domain.CategoryBreakdown{
			{CategoryID: catID, CategoryName: "Makan", Type: "expense", Currency: "IDR", TotalAmount: 150000, TransactionCount: 1},
		}, nil)

		res, err := svc.GetSummary(context.Background(), userID, nil, nil, " idr ")
		assert.NoError(t, err)
		assert.Equal(t, int64(350000), res.CashflowByCurrency[0].NetCashflow)
		assert.Len(t, res.BalancesByCurrency, 1)
		assert.Len(t, res.CategoryBreakdown, 1)
		mockRepo.AssertExpectations(t)
	})

	t.Run("rejects invalid currency and inverted date range", func(t *testing.T) {
		svc := service.NewReportService(new(MockReportRepository))

		_, err1 := svc.GetSummary(context.Background(), userID, nil, nil, "ID1")
		assert.ErrorIs(t, err1, domain.ErrValidationFailed)

		now := time.Now().UTC()
		earlier := now.Add(-24 * time.Hour)
		_, err2 := svc.GetSummary(context.Background(), userID, &now, &earlier, "")
		assert.ErrorIs(t, err2, domain.ErrValidationFailed)
	})
}

func TestReportService_GetMonthly(t *testing.T) {
	userID := uuid.New()

	t.Run("calculates net cashflow for monthly points and defaults year", func(t *testing.T) {
		mockRepo := new(MockReportRepository)
		svc := service.NewReportService(mockRepo)

		mockRepo.On("GetMonthlyCashflow", mock.Anything, userID, domain.MonthlyReportFilter{
			Year:     2026,
			Currency: "IDR",
		}).Return([]domain.MonthlyCashflowPoint{
			{Month: 12, Currency: "IDR", TotalIncome: 1000000, TotalExpense: 400000},
		}, nil)

		res, err := svc.GetMonthly(context.Background(), userID, 2026, "idr")
		assert.NoError(t, err)
		assert.Equal(t, 2026, res.Year)
		assert.Equal(t, int64(600000), res.Months[0].NetCashflow)
	})

	t.Run("rejects out-of-range year", func(t *testing.T) {
		svc := service.NewReportService(new(MockReportRepository))
		_, err := svc.GetMonthly(context.Background(), userID, 1999, "")
		assert.ErrorIs(t, err, domain.ErrValidationFailed)
	})
}
