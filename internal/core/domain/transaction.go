package domain

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

const (
	TransactionTypeIncome   = "income"
	TransactionTypeExpense  = "expense"
	TransactionTypeTransfer = "transfer"
)

// Transaction represents an income, expense, or inter-wallet transfer entry.
type Transaction struct {
	ID             uuid.UUID  `json:"id" db:"id"`
	UserID         uuid.UUID  `json:"user_id" db:"user_id"`
	WalletID       uuid.UUID  `json:"wallet_id" db:"wallet_id"`
	TargetWalletID *uuid.UUID `json:"target_wallet_id,omitempty" db:"target_wallet_id"`
	CategoryID     *uuid.UUID `json:"category_id,omitempty" db:"category_id"`
	Type           string     `json:"type" db:"type"`
	Amount         int64      `json:"amount" db:"amount"`
	Description    string     `json:"description" db:"description"`
	OccurredAt     time.Time  `json:"occurred_at" db:"occurred_at"`
	CreatedAt      time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at" db:"updated_at"`
}

// CreateTransactionRequest represents the payload to record a new transaction.
type CreateTransactionRequest struct {
	WalletID       uuid.UUID  `json:"wallet_id" validate:"required"`
	TargetWalletID *uuid.UUID `json:"target_wallet_id"`
	CategoryID     *uuid.UUID `json:"category_id"`
	Type           string     `json:"type" validate:"required,oneof=income expense transfer"`
	Amount         int64      `json:"amount" validate:"required,gt=0"`
	Description    string     `json:"description" validate:"max=255"`
	OccurredAt     *time.Time `json:"occurred_at"`
}

// UpdateTransactionRequest represents metadata-only updates (immutable amount/wallet/type for ledger integrity).
type UpdateTransactionRequest struct {
	Description *string    `json:"description" validate:"omitempty,max=255"`
	OccurredAt  *time.Time `json:"occurred_at"`
}

// TransactionResponse represents transaction data returned by API endpoints.
type TransactionResponse struct {
	ID             uuid.UUID  `json:"id"`
	WalletID       uuid.UUID  `json:"wallet_id"`
	TargetWalletID *uuid.UUID `json:"target_wallet_id,omitempty"`
	CategoryID     *uuid.UUID `json:"category_id,omitempty"`
	Type           string     `json:"type"`
	Amount         int64      `json:"amount"`
	Description    string     `json:"description"`
	OccurredAt     time.Time  `json:"occurred_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// TransactionFilter specifies query filters and pagination for listing transactions.
type TransactionFilter struct {
	WalletID   *uuid.UUID
	CategoryID *uuid.UUID
	Type       string
	StartDate  *time.Time
	EndDate    *time.Time
	Page       int
	Limit      int
}

// PaginationMeta holds pagination metadata for list responses.
type PaginationMeta struct {
	Page  int   `json:"page"`
	Limit int   `json:"limit"`
	Total int64 `json:"total"`
}

// TransactionListResponse represents a paginated list of transactions.
type TransactionListResponse struct {
	Transactions []TransactionResponse `json:"transactions"`
	Meta         PaginationMeta        `json:"meta"`
}

// ToResponse converts a Transaction entity into TransactionResponse.
func (t *Transaction) ToResponse() TransactionResponse {
	return TransactionResponse{
		ID:             t.ID,
		WalletID:       t.WalletID,
		TargetWalletID: t.TargetWalletID,
		CategoryID:     t.CategoryID,
		Type:           t.Type,
		Amount:         t.Amount,
		Description:    t.Description,
		OccurredAt:     t.OccurredAt,
		CreatedAt:      t.CreatedAt,
		UpdatedAt:      t.UpdatedAt,
	}
}

var (
	// ErrTransactionNotFound is returned when a transaction does not exist or is not owned by the user.
	ErrTransactionNotFound = errors.New("transaction not found")

	// ErrSameWalletTransfer is returned when wallet_id equals target_wallet_id in a transfer.
	ErrSameWalletTransfer = errors.New("source and target wallets must be different")

	// ErrCurrencyMismatch is returned when transferring between wallets with different currencies.
	ErrCurrencyMismatch = errors.New("wallet currencies do not match")

	// ErrCategoryTypeMismatch is returned when category type does not match transaction type (income/expense).
	ErrCategoryTypeMismatch = errors.New("category type does not match transaction type")
)
