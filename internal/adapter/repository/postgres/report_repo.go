package postgres

import (
	"context"
	"fmt"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type reportRepository struct {
	db *pgxpool.Pool
}

// NewReportRepository creates a PostgreSQL implementation of port.ReportRepository.
func NewReportRepository(db *pgxpool.Pool) port.ReportRepository {
	return &reportRepository{db: db}
}

func (r *reportRepository) GetBalancesByCurrency(ctx context.Context, userID uuid.UUID, currency string) ([]domain.CurrencyBalance, error) {
	query := `
		SELECT currency, COALESCE(SUM(balance), 0)::BIGINT, COUNT(*)::INT
		FROM wallets
		WHERE user_id = $1 AND ($2 = '' OR currency = $2)
		GROUP BY currency
		ORDER BY currency ASC
	`

	rows, err := r.db.Query(ctx, query, userID, currency)
	if err != nil {
		return nil, fmt.Errorf("failed to query wallet balances by currency: %w", err)
	}
	defer rows.Close()

	balances := make([]domain.CurrencyBalance, 0)
	for rows.Next() {
		var b domain.CurrencyBalance
		if err := rows.Scan(&b.Currency, &b.TotalBalance, &b.WalletCount); err != nil {
			return nil, fmt.Errorf("failed to scan currency balance: %w", err)
		}
		balances = append(balances, b)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate currency balances: %w", err)
	}

	return balances, nil
}

func (r *reportRepository) GetCashflowByCurrency(ctx context.Context, userID uuid.UUID, filter domain.ReportSummaryFilter) ([]domain.CurrencyCashflow, error) {
	query := `
		SELECT
			w.currency,
			COALESCE(SUM(CASE WHEN t.type = 'income' THEN t.amount ELSE 0 END), 0)::BIGINT AS total_income,
			COALESCE(SUM(CASE WHEN t.type = 'expense' THEN t.amount ELSE 0 END), 0)::BIGINT AS total_expense
		FROM transactions t
		INNER JOIN wallets w ON w.id = t.wallet_id AND w.user_id = t.user_id
		WHERE t.user_id = $1
		  AND t.type IN ('income', 'expense')
		  AND t.occurred_at >= $2
		  AND t.occurred_at <= $3
		  AND ($4 = '' OR w.currency = $4)
		GROUP BY w.currency
		ORDER BY w.currency ASC
	`

	rows, err := r.db.Query(ctx, query, userID, filter.StartDate, filter.EndDate, filter.Currency)
	if err != nil {
		return nil, fmt.Errorf("failed to query cashflow summary: %w", err)
	}
	defer rows.Close()

	cashflows := make([]domain.CurrencyCashflow, 0)
	for rows.Next() {
		var c domain.CurrencyCashflow
		if err := rows.Scan(&c.Currency, &c.TotalIncome, &c.TotalExpense); err != nil {
			return nil, fmt.Errorf("failed to scan cashflow summary: %w", err)
		}
		cashflows = append(cashflows, c)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate cashflow summary: %w", err)
	}

	return cashflows, nil
}

func (r *reportRepository) GetCategoryBreakdown(ctx context.Context, userID uuid.UUID, filter domain.ReportSummaryFilter) ([]domain.CategoryBreakdown, error) {
	query := `
		SELECT
			c.id,
			c.name,
			t.type,
			w.currency,
			COALESCE(SUM(t.amount), 0)::BIGINT AS total_amount,
			COUNT(*)::INT AS tx_count
		FROM transactions t
		INNER JOIN wallets w ON w.id = t.wallet_id AND w.user_id = t.user_id
		INNER JOIN categories c ON c.id = t.category_id AND c.user_id = t.user_id
		WHERE t.user_id = $1
		  AND t.type IN ('income', 'expense')
		  AND t.occurred_at >= $2
		  AND t.occurred_at <= $3
		  AND ($4 = '' OR w.currency = $4)
		GROUP BY c.id, c.name, t.type, w.currency
		ORDER BY total_amount DESC, c.name ASC
	`

	rows, err := r.db.Query(ctx, query, userID, filter.StartDate, filter.EndDate, filter.Currency)
	if err != nil {
		return nil, fmt.Errorf("failed to query category breakdown: %w", err)
	}
	defer rows.Close()

	breakdown := make([]domain.CategoryBreakdown, 0)
	for rows.Next() {
		var item domain.CategoryBreakdown
		if err := rows.Scan(
			&item.CategoryID,
			&item.CategoryName,
			&item.Type,
			&item.Currency,
			&item.TotalAmount,
			&item.TransactionCount,
		); err != nil {
			return nil, fmt.Errorf("failed to scan category breakdown: %w", err)
		}
		breakdown = append(breakdown, item)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate category breakdown: %w", err)
	}

	return breakdown, nil
}

func (r *reportRepository) GetMonthlyCashflow(ctx context.Context, userID uuid.UUID, filter domain.MonthlyReportFilter) ([]domain.MonthlyCashflowPoint, error) {
	query := `
		WITH bounds AS (
			SELECT
				make_timestamptz($2::INT, 1, 1, 0, 0, 0, 'UTC') AS year_start,
				make_timestamptz($2::INT + 1, 1, 1, 0, 0, 0, 'UTC') AS next_year_start
		)
		SELECT
			EXTRACT(MONTH FROM (t.occurred_at AT TIME ZONE 'UTC'))::INT AS month_num,
			w.currency,
			COALESCE(SUM(CASE WHEN t.type = 'income' THEN t.amount ELSE 0 END), 0)::BIGINT AS total_income,
			COALESCE(SUM(CASE WHEN t.type = 'expense' THEN t.amount ELSE 0 END), 0)::BIGINT AS total_expense
		FROM transactions t
		CROSS JOIN bounds b
		INNER JOIN wallets w ON w.id = t.wallet_id AND w.user_id = t.user_id
		WHERE t.user_id = $1
		  AND t.type IN ('income', 'expense')
		  AND t.occurred_at >= b.year_start
		  AND t.occurred_at < b.next_year_start
		  AND ($3 = '' OR w.currency = $3)
		GROUP BY month_num, w.currency
		ORDER BY month_num ASC, w.currency ASC
	`

	rows, err := r.db.Query(ctx, query, userID, filter.Year, filter.Currency)
	if err != nil {
		return nil, fmt.Errorf("failed to query monthly cashflow: %w", err)
	}
	defer rows.Close()

	points := make([]domain.MonthlyCashflowPoint, 0)
	for rows.Next() {
		var p domain.MonthlyCashflowPoint
		if err := rows.Scan(&p.Month, &p.Currency, &p.TotalIncome, &p.TotalExpense); err != nil {
			return nil, fmt.Errorf("failed to scan monthly cashflow: %w", err)
		}
		points = append(points, p)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate monthly cashflow: %w", err)
	}

	return points, nil
}
