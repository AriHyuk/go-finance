package domain

import (
	"time"

	"github.com/google/uuid"
)

// ReportPeriod represents the inclusive UTC time window for summary reports.
type ReportPeriod struct {
	StartDate time.Time `json:"start_date"`
	EndDate   time.Time `json:"end_date"`
}

// ReportSummaryFilter defines filters for cashflow summary aggregation.
type ReportSummaryFilter struct {
	StartDate time.Time
	EndDate   time.Time
	Currency  string
}

// MonthlyReportFilter defines filters for monthly cashflow breakdown.
type MonthlyReportFilter struct {
	Year     int
	Currency string
}

// CurrencyBalance represents aggregated wallet balances for a single currency.
type CurrencyBalance struct {
	Currency     string `json:"currency"`
	TotalBalance int64  `json:"total_balance"`
	WalletCount  int    `json:"wallet_count"`
}

// CurrencyCashflow represents total income, expense, and net cashflow for a currency.
type CurrencyCashflow struct {
	Currency     string `json:"currency"`
	TotalIncome  int64  `json:"total_income"`
	TotalExpense int64  `json:"total_expense"`
	NetCashflow  int64  `json:"net_cashflow"`
}

// CategoryBreakdown represents aggregated transaction totals per category and currency.
type CategoryBreakdown struct {
	CategoryID       uuid.UUID `json:"category_id"`
	CategoryName     string    `json:"category_name"`
	Type             string    `json:"type"`
	Currency         string    `json:"currency"`
	TotalAmount      int64     `json:"total_amount"`
	TransactionCount int       `json:"transaction_count"`
}

// SummaryReportResponse represents the financial summary response.
type SummaryReportResponse struct {
	Period             ReportPeriod        `json:"period"`
	BalancesByCurrency []CurrencyBalance   `json:"balances_by_currency"`
	CashflowByCurrency []CurrencyCashflow  `json:"cashflow_by_currency"`
	CategoryBreakdown  []CategoryBreakdown `json:"category_breakdown"`
}

// MonthlyCashflowPoint represents income/expense/net for a calendar month (1-12) and currency.
type MonthlyCashflowPoint struct {
	Month        int    `json:"month"`
	Currency     string `json:"currency"`
	TotalIncome  int64  `json:"total_income"`
	TotalExpense int64  `json:"total_expense"`
	NetCashflow  int64  `json:"net_cashflow"`
}

// MonthlyReportResponse represents the monthly cashflow trend response for a year.
type MonthlyReportResponse struct {
	Year     int                    `json:"year"`
	Currency string                 `json:"currency,omitempty"`
	Months   []MonthlyCashflowPoint `json:"months"`
}
