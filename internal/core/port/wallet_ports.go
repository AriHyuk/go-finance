package port

import (
	"context"
	"go-finance/internal/core/domain"

	"github.com/google/uuid"
)

// WalletRepository defines persistence operations for user wallets.
type WalletRepository interface {
	Create(ctx context.Context, wallet *domain.Wallet) error
	FindByIDAndUserID(ctx context.Context, id, userID uuid.UUID) (*domain.Wallet, error)
	ListByUserID(ctx context.Context, userID uuid.UUID) ([]domain.Wallet, error)
	Update(ctx context.Context, wallet *domain.Wallet) error
	Delete(ctx context.Context, id, userID uuid.UUID) error
}

// WalletService defines business operations for managing wallets.
type WalletService interface {
	Create(ctx context.Context, userID uuid.UUID, req domain.CreateWalletRequest) (*domain.WalletResponse, error)
	GetByID(ctx context.Context, userID, walletID uuid.UUID) (*domain.WalletResponse, error)
	List(ctx context.Context, userID uuid.UUID) ([]domain.WalletResponse, error)
	Update(ctx context.Context, userID, walletID uuid.UUID, req domain.UpdateWalletRequest) (*domain.WalletResponse, error)
	Delete(ctx context.Context, userID, walletID uuid.UUID) error
}
