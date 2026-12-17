package service

import (
	"context"
	"fmt"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/port"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	minReportYear = 2000
	maxReportYear = 2100
)

type reportService struct {
	reportRepo port.ReportRepository
}

// NewReportService constructs a ReportService backed by ReportRepository.
func NewReportService(reportRepo port.ReportRepository) port.ReportService {
	return &reportService{reportRepo: reportRepo}
}

func (s *reportService) GetSummary(ctx context.Context, userID uuid.UUID, startDate, endDate *time.Time, currency string) (*domain.SummaryReportResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	normalizedCurrency, err := normalizeCurrencyFilter(currency)
	if err != nil {
		return nil, err
	}

	period, err := resolveSummaryPeriod(startDate, endDate, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	filter := domain.ReportSummaryFilter{
		StartDate: period.StartDate,
		EndDate:   period.EndDate,
		Currency:  normalizedCurrency,
	}

	balances, err := s.reportRepo.GetBalancesByCurrency(ctx, userID, normalizedCurrency)
	if err != nil {
		return nil, err
	}
	cashflows, err := s.reportRepo.GetCashflowByCurrency(ctx, userID, filter)
	if err != nil {
		return nil, err
	}
	breakdown, err := s.reportRepo.GetCategoryBreakdown(ctx, userID, filter)
	if err != nil {
		return nil, err
	}

	if balances == nil {
		balances = make([]domain.CurrencyBalance, 0)
	}
	if cashflows == nil {
		cashflows = make([]domain.CurrencyCashflow, 0)
	} else {
		for i := range cashflows {
			cashflows[i].NetCashflow = cashflows[i].TotalIncome - cashflows[i].TotalExpense
		}
	}
	if breakdown == nil {
		breakdown = make([]domain.CategoryBreakdown, 0)
	}

	return &domain.SummaryReportResponse{
		Period:             period,
		BalancesByCurrency: balances,
		CashflowByCurrency: cashflows,
		CategoryBreakdown:  breakdown,
	}, nil
}

func (s *reportService) GetMonthly(ctx context.Context, userID uuid.UUID, year int, currency string) (*domain.MonthlyReportResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	if year == 0 {
		year = time.Now().UTC().Year()
	}
	if year < minReportYear || year > maxReportYear {
		return nil, fmt.Errorf("%w: year must be between %d and %d", domain.ErrValidationFailed, minReportYear, maxReportYear)
	}

	normalizedCurrency, err := normalizeCurrencyFilter(currency)
	if err != nil {
		return nil, err
	}

	points, err := s.reportRepo.GetMonthlyCashflow(ctx, userID, domain.MonthlyReportFilter{
		Year:     year,
		Currency: normalizedCurrency,
	})
	if err != nil {
		return nil, err
	}

	if points == nil {
		points = make([]domain.MonthlyCashflowPoint, 0)
	} else {
		for i := range points {
			points[i].NetCashflow = points[i].TotalIncome - points[i].TotalExpense
		}
	}

	return &domain.MonthlyReportResponse{
		Year:     year,
		Currency: normalizedCurrency,
		Months:   points,
	}, nil
}

func normalizeCurrencyFilter(raw string) (string, error) {
	currency := strings.ToUpper(strings.TrimSpace(raw))
	if currency == "" {
		return "", nil
	}
	if len(currency) != 3 {
		return "", fmt.Errorf("%w: currency must be a 3-letter ISO code", domain.ErrValidationFailed)
	}
	for i := 0; i < len(currency); i++ {
		if currency[i] < 'A' || currency[i] > 'Z' {
			return "", fmt.Errorf("%w: currency must be alphabetic", domain.ErrValidationFailed)
		}
	}
	return currency, nil
}

func resolveSummaryPeriod(startDate, endDate *time.Time, now time.Time) (domain.ReportPeriod, error) {
	var start, end time.Time

	switch {
	case startDate != nil && endDate != nil:
		start = startDate.UTC()
		end = endDate.UTC()
	case startDate != nil:
		start = startDate.UTC()
		if now.After(start) {
			end = now
		} else {
			end = start.AddDate(0, 1, 0).Add(-time.Nanosecond)
		}
	case endDate != nil:
		end = endDate.UTC()
		start = time.Date(end.Year(), end.Month(), 1, 0, 0, 0, 0, time.UTC)
	default:
		start = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		end = start.AddDate(0, 1, 0).Add(-time.Nanosecond)
	}

	if start.After(end) {
		return domain.ReportPeriod{}, fmt.Errorf("%w: start_date must be before or equal to end_date", domain.ErrValidationFailed)
	}

	return domain.ReportPeriod{
		StartDate: start,
		EndDate:   end,
	}, nil
}
