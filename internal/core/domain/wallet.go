package domain

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

const DefaultCurrency = "IDR"

const (
	WalletTypeCash    = "cash"
	WalletTypeBank    = "bank"
	WalletTypeEWallet = "ewallet"
	WalletTypeOther   = "other"
)

// Wallet represents a user-owned financial account/wallet.
type Wallet struct {
	ID        uuid.UUID `json:"id" db:"id"`
	UserID    uuid.UUID `json:"user_id" db:"user_id"`
	Name      string    `json:"name" db:"name"`
	Type      string    `json:"type" db:"type"`
	Currency  string    `json:"currency" db:"currency"`
	Balance   int64     `json:"balance" db:"balance"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
}

// CreateWalletRequest represents the payload to create a new wallet.
type CreateWalletRequest struct {
	Name           string `json:"name" validate:"required,min=1,max=100"`
	Type           string `json:"type" validate:"required,oneof=cash bank ewallet other"`
	Currency       string `json:"currency" validate:"omitempty,len=3,alpha"`
	InitialBalance int64  `json:"initial_balance" validate:"gte=0"`
}

// UpdateWalletRequest represents metadata updates for a wallet (balance is mutated only via transactions).
type UpdateWalletRequest struct {
	Name *string `json:"name" validate:"omitempty,min=1,max=100"`
	Type *string `json:"type" validate:"omitempty,oneof=cash bank ewallet other"`
}

// WalletResponse represents wallet data returned by API endpoints.
type WalletResponse struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Currency  string    `json:"currency"`
	Balance   int64     `json:"balance"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ToResponse maps a Wallet entity to WalletResponse.
func (w *Wallet) ToResponse() WalletResponse {
	return WalletResponse{
		ID:        w.ID,
		Name:      w.Name,
		Type:      w.Type,
		Currency:  w.Currency,
		Balance:   w.Balance,
		CreatedAt: w.CreatedAt,
		UpdatedAt: w.UpdatedAt,
	}
}

var (
	// ErrWalletNotFound is returned when a wallet does not exist or is not owned by the caller.
	ErrWalletNotFound = errors.New("wallet not found")

	// ErrDuplicateWalletName is returned when a user creates or renames a wallet to an existing name.
	ErrDuplicateWalletName = errors.New("wallet name already exists")

	// ErrWalletInUse is returned when attempting to delete a wallet referenced by transactions.
	ErrWalletInUse = errors.New("wallet is referenced by existing transactions")

	// ErrInsufficientBalance is returned when a debit exceeds available wallet balance.
	ErrInsufficientBalance = errors.New("insufficient wallet balance")
)
