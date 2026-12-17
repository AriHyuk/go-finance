package port

import (
	"context"
	"go-finance/internal/core/domain"
	"time"

	"github.com/google/uuid"
)

// ReportRepository defines read-only aggregation queries for financial reports.
type ReportRepository interface {
	GetBalancesByCurrency(ctx context.Context, userID uuid.UUID, currency string) ([]domain.CurrencyBalance, error)
	GetCashflowByCurrency(ctx context.Context, userID uuid.UUID, filter domain.ReportSummaryFilter) ([]domain.CurrencyCashflow, error)
	GetCategoryBreakdown(ctx context.Context, userID uuid.UUID, filter domain.ReportSummaryFilter) ([]domain.CategoryBreakdown, error)
	GetMonthlyCashflow(ctx context.Context, userID uuid.UUID, filter domain.MonthlyReportFilter) ([]domain.MonthlyCashflowPoint, error)
}

// ReportService defines business operations for generating financial reports.
type ReportService interface {
	GetSummary(ctx context.Context, userID uuid.UUID, startDate, endDate *time.Time, currency string) (*domain.SummaryReportResponse, error)
	GetMonthly(ctx context.Context, userID uuid.UUID, year int, currency string) (*domain.MonthlyReportResponse, error)
}
