package postgres

import (
	"context"
	"errors"
	"fmt"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type walletRepository struct {
	db *pgxpool.Pool
}

// NewWalletRepository creates a PostgreSQL implementation of port.WalletRepository.
func NewWalletRepository(db *pgxpool.Pool) port.WalletRepository {
	return &walletRepository{db: db}
}

func (r *walletRepository) Create(ctx context.Context, wallet *domain.Wallet) error {
	query := `
		INSERT INTO wallets (user_id, name, type, currency, balance)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at, updated_at
	`

	err := r.db.QueryRow(ctx, query,
		wallet.UserID,
		wallet.Name,
		wallet.Type,
		wallet.Currency,
		wallet.Balance,
	).Scan(&wallet.ID, &wallet.CreatedAt, &wallet.UpdatedAt)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return domain.ErrDuplicateWalletName
		}
		return fmt.Errorf("failed to create wallet: %w", err)
	}

	return nil
}

func (r *walletRepository) FindByIDAndUserID(ctx context.Context, id, userID uuid.UUID) (*domain.Wallet, error) {
	query := `
		SELECT id, user_id, name, type, currency, balance, created_at, updated_at
		FROM wallets
		WHERE id = $1 AND user_id = $2
	`

	var wallet domain.Wallet
	err := r.db.QueryRow(ctx, query, id, userID).Scan(
		&wallet.ID,
		&wallet.UserID,
		&wallet.Name,
		&wallet.Type,
		&wallet.Currency,
		&wallet.Balance,
		&wallet.CreatedAt,
		&wallet.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrWalletNotFound
		}
		return nil, fmt.Errorf("failed to find wallet: %w", err)
	}

	return &wallet, nil
}

func (r *walletRepository) ListByUserID(ctx context.Context, userID uuid.UUID) ([]domain.Wallet, error) {
	query := `
		SELECT id, user_id, name, type, currency, balance, created_at, updated_at
		FROM wallets
		WHERE user_id = $1
		ORDER BY created_at ASC
	`

	rows, err := r.db.Query(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to list wallets: %w", err)
	}
	defer rows.Close()

	wallets := make([]domain.Wallet, 0)
	for rows.Next() {
		var w domain.Wallet
		if err := rows.Scan(
			&w.ID,
			&w.UserID,
			&w.Name,
			&w.Type,
			&w.Currency,
			&w.Balance,
			&w.CreatedAt,
			&w.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan wallet: %w", err)
		}
		wallets = append(wallets, w)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate wallets: %w", err)
	}

	return wallets, nil
}

func (r *walletRepository) Update(ctx context.Context, wallet *domain.Wallet) error {
	query := `
		UPDATE wallets
		SET name = $1, type = $2
		WHERE id = $3 AND user_id = $4
		RETURNING updated_at
	`

	err := r.db.QueryRow(ctx, query,
		wallet.Name,
		wallet.Type,
		wallet.ID,
		wallet.UserID,
	).Scan(&wallet.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrWalletNotFound
		}
		if isPGCode(err, pgCodeUniqueViolation) {
			return domain.ErrDuplicateWalletName
		}
		return fmt.Errorf("failed to update wallet: %w", err)
	}

	return nil
}

func (r *walletRepository) Delete(ctx context.Context, id, userID uuid.UUID) error {
	query := `DELETE FROM wallets WHERE id = $1 AND user_id = $2`

	tag, err := r.db.Exec(ctx, query, id, userID)
	if err != nil {
		if isPGCode(err, pgCodeForeignKeyViolation) {
			return domain.ErrWalletInUse
		}
		return fmt.Errorf("failed to delete wallet: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrWalletNotFound
	}

	return nil
}
