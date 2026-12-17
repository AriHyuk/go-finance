package postgres

import (
	"context"
	"errors"
	"fmt"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/port"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type transactionRepository struct {
	db *pgxpool.Pool
}

type walletSnapshot struct {
	currency string
	balance  int64
}

// NewTransactionRepository creates a PostgreSQL implementation of port.TransactionRepository.
func NewTransactionRepository(db *pgxpool.Pool) port.TransactionRepository {
	return &transactionRepository{db: db}
}

func (r *transactionRepository) CreateWithBalanceUpdate(ctx context.Context, txData *domain.Transaction) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	walletIDs := []uuid.UUID{txData.WalletID}
	if txData.Type == domain.TransactionTypeTransfer && txData.TargetWalletID != nil {
		walletIDs = append(walletIDs, *txData.TargetWalletID)
	}

	wallets, err := lockWalletsOrdered(ctx, tx, txData.UserID, walletIDs)
	if err != nil {
		return err
	}

	src := wallets[txData.WalletID]

	switch txData.Type {
	case domain.TransactionTypeTransfer:
		dst := wallets[*txData.TargetWalletID]
		if src.currency != dst.currency {
			return domain.ErrCurrencyMismatch
		}
		if src.balance < txData.Amount {
			return domain.ErrInsufficientBalance
		}
		if err := adjustWalletBalance(ctx, tx, txData.WalletID, txData.UserID, -txData.Amount); err != nil {
			return err
		}
		if err := adjustWalletBalance(ctx, tx, *txData.TargetWalletID, txData.UserID, txData.Amount); err != nil {
			return err
		}

	case domain.TransactionTypeIncome, domain.TransactionTypeExpense:
		if err := verifyCategoryOwnershipAndType(ctx, tx, *txData.CategoryID, txData.UserID, txData.Type); err != nil {
			return err
		}
		delta := txData.Amount
		if txData.Type == domain.TransactionTypeExpense {
			if src.balance < txData.Amount {
				return domain.ErrInsufficientBalance
			}
			delta = -txData.Amount
		}
		if err := adjustWalletBalance(ctx, tx, txData.WalletID, txData.UserID, delta); err != nil {
			return err
		}
	}

	insertQuery := `
		INSERT INTO transactions (user_id, wallet_id, target_wallet_id, category_id, type, amount, description, occurred_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, created_at, updated_at
	`
	err = tx.QueryRow(ctx, insertQuery,
		txData.UserID,
		txData.WalletID,
		txData.TargetWalletID,
		txData.CategoryID,
		txData.Type,
		txData.Amount,
		txData.Description,
		txData.OccurredAt,
	).Scan(&txData.ID, &txData.CreatedAt, &txData.UpdatedAt)
	if err != nil {
		return fmt.Errorf("failed to insert transaction: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

func (r *transactionRepository) FindByIDAndUserID(ctx context.Context, id, userID uuid.UUID) (*domain.Transaction, error) {
	query := `
		SELECT id, user_id, wallet_id, target_wallet_id, category_id, type, amount, description, occurred_at, created_at, updated_at
		FROM transactions
		WHERE id = $1 AND user_id = $2
	`

	var t domain.Transaction
	err := r.db.QueryRow(ctx, query, id, userID).Scan(
		&t.ID,
		&t.UserID,
		&t.WalletID,
		&t.TargetWalletID,
		&t.CategoryID,
		&t.Type,
		&t.Amount,
		&t.Description,
		&t.OccurredAt,
		&t.CreatedAt,
		&t.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrTransactionNotFound
		}
		return nil, fmt.Errorf("failed to find transaction: %w", err)
	}

	return &t, nil
}

func (r *transactionRepository) ListByUserID(ctx context.Context, userID uuid.UUID, filter domain.TransactionFilter) ([]domain.Transaction, int64, error) {
	conditions := []string{"user_id = $1"}
	args := []any{userID}
	argIdx := 2

	if filter.WalletID != nil {
		conditions = append(conditions, fmt.Sprintf("(wallet_id = $%d OR target_wallet_id = $%d)", argIdx, argIdx))
		args = append(args, *filter.WalletID)
		argIdx++
	}
	if filter.CategoryID != nil {
		conditions = append(conditions, fmt.Sprintf("category_id = $%d", argIdx))
		args = append(args, *filter.CategoryID)
		argIdx++
	}
	if filter.Type != "" {
		conditions = append(conditions, fmt.Sprintf("type = $%d", argIdx))
		args = append(args, filter.Type)
		argIdx++
	}
	if filter.StartDate != nil {
		conditions = append(conditions, fmt.Sprintf("occurred_at >= $%d", argIdx))
		args = append(args, *filter.StartDate)
		argIdx++
	}
	if filter.EndDate != nil {
		conditions = append(conditions, fmt.Sprintf("occurred_at <= $%d", argIdx))
		args = append(args, *filter.EndDate)
		argIdx++
	}

	whereClause := strings.Join(conditions, " AND ")

	var total int64
	countQuery := "SELECT COUNT(*) FROM transactions WHERE " + whereClause
	if err := r.db.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count transactions: %w", err)
	}

	offset := (filter.Page - 1) * filter.Limit
	listQuery := fmt.Sprintf(`
		SELECT id, user_id, wallet_id, target_wallet_id, category_id, type, amount, description, occurred_at, created_at, updated_at
		FROM transactions
		WHERE %s
		ORDER BY occurred_at DESC, created_at DESC
		LIMIT $%d OFFSET $%d
	`, whereClause, argIdx, argIdx+1)
	args = append(args, filter.Limit, offset)

	rows, err := r.db.Query(ctx, listQuery, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list transactions: %w", err)
	}
	defer rows.Close()

	transactions := make([]domain.Transaction, 0)
	for rows.Next() {
		var t domain.Transaction
		if err := rows.Scan(
			&t.ID,
			&t.UserID,
			&t.WalletID,
			&t.TargetWalletID,
			&t.CategoryID,
			&t.Type,
			&t.Amount,
			&t.Description,
			&t.OccurredAt,
			&t.CreatedAt,
			&t.UpdatedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("failed to scan transaction: %w", err)
		}
		transactions = append(transactions, t)
	}

	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("failed to iterate transactions: %w", err)
	}

	return transactions, total, nil
}

func (r *transactionRepository) UpdateMetadata(ctx context.Context, txData *domain.Transaction) error {
	query := `
		UPDATE transactions
		SET description = $1, occurred_at = $2
		WHERE id = $3 AND user_id = $4
		RETURNING updated_at
	`

	err := r.db.QueryRow(ctx, query,
		txData.Description,
		txData.OccurredAt,
		txData.ID,
		txData.UserID,
	).Scan(&txData.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrTransactionNotFound
		}
		return fmt.Errorf("failed to update transaction metadata: %w", err)
	}

	return nil
}

func (r *transactionRepository) DeleteWithBalanceRevert(ctx context.Context, id, userID uuid.UUID) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	var (
		walletID       uuid.UUID
		targetWalletID *uuid.UUID
		txType         string
		amount         int64
	)

	lockTxQuery := `
		SELECT wallet_id, target_wallet_id, type, amount
		FROM transactions
		WHERE id = $1 AND user_id = $2
		FOR UPDATE
	`
	err = tx.QueryRow(ctx, lockTxQuery, id, userID).Scan(&walletID, &targetWalletID, &txType, &amount)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrTransactionNotFound
		}
		return fmt.Errorf("failed to lock transaction: %w", err)
	}

	walletIDs := []uuid.UUID{walletID}
	if txType == domain.TransactionTypeTransfer && targetWalletID != nil {
		walletIDs = append(walletIDs, *targetWalletID)
	}

	wallets, err := lockWalletsOrdered(ctx, tx, userID, walletIDs)
	if err != nil {
		return err
	}

	switch txType {
	case domain.TransactionTypeIncome:
		if wallets[walletID].balance < amount {
			return domain.ErrInsufficientBalance
		}
		if err := adjustWalletBalance(ctx, tx, walletID, userID, -amount); err != nil {
			return err
		}
	case domain.TransactionTypeExpense:
		if err := adjustWalletBalance(ctx, tx, walletID, userID, amount); err != nil {
			return err
		}
	case domain.TransactionTypeTransfer:
		if wallets[*targetWalletID].balance < amount {
			return domain.ErrInsufficientBalance
		}
		if err := adjustWalletBalance(ctx, tx, walletID, userID, amount); err != nil {
			return err
		}
		if err := adjustWalletBalance(ctx, tx, *targetWalletID, userID, -amount); err != nil {
			return err
		}
	}

	tag, err := tx.Exec(ctx, `DELETE FROM transactions WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return fmt.Errorf("failed to delete transaction: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrTransactionNotFound
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit transaction delete: %w", err)
	}

	return nil
}

// lockWalletsOrdered locks unique wallet rows in deterministic UUID order to prevent deadlocks.
func lockWalletsOrdered(ctx context.Context, tx pgx.Tx, userID uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]walletSnapshot, error) {
	seen := make(map[uuid.UUID]struct{}, len(ids))
	idStrings := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		idStrings = append(idStrings, id.String())
	}

	query := `
		SELECT id, currency, balance
		FROM wallets
		WHERE id = ANY($1::uuid[]) AND user_id = $2
		ORDER BY id ASC
		FOR UPDATE
	`
	rows, err := tx.Query(ctx, query, idStrings, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to lock wallets: %w", err)
	}
	defer rows.Close()

	snapshots := make(map[uuid.UUID]walletSnapshot, len(idStrings))
	for rows.Next() {
		var id uuid.UUID
		var snap walletSnapshot
		if err := rows.Scan(&id, &snap.currency, &snap.balance); err != nil {
			return nil, fmt.Errorf("failed to scan locked wallet: %w", err)
		}
		snapshots[id] = snap
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate locked wallets: %w", err)
	}

	if len(snapshots) != len(seen) {
		return nil, domain.ErrWalletNotFound
	}

	return snapshots, nil
}

func adjustWalletBalance(ctx context.Context, tx pgx.Tx, walletID, userID uuid.UUID, delta int64) error {
	tag, err := tx.Exec(ctx, `UPDATE wallets SET balance = balance + $1 WHERE id = $2 AND user_id = $3`, delta, walletID, userID)
	if err != nil {
		return fmt.Errorf("failed to update wallet balance: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrWalletNotFound
	}
	return nil
}

func verifyCategoryOwnershipAndType(ctx context.Context, tx pgx.Tx, categoryID, userID uuid.UUID, expectedType string) error {
	var catType string
	err := tx.QueryRow(ctx, `SELECT type FROM categories WHERE id = $1 AND user_id = $2`, categoryID, userID).Scan(&catType)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrCategoryNotFound
		}
		return fmt.Errorf("failed to verify category: %w", err)
	}
	if catType != expectedType {
		return domain.ErrCategoryTypeMismatch
	}
	return nil
}
