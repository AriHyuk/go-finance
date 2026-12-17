package port

import (
	"context"
	"go-finance/internal/core/domain"

	"github.com/google/uuid"
)

// TransactionRepository defines atomic persistence operations for financial transactions.
type TransactionRepository interface {
	CreateWithBalanceUpdate(ctx context.Context, txData *domain.Transaction) error
	FindByIDAndUserID(ctx context.Context, id, userID uuid.UUID) (*domain.Transaction, error)
	ListByUserID(ctx context.Context, userID uuid.UUID, filter domain.TransactionFilter) ([]domain.Transaction, int64, error)
	UpdateMetadata(ctx context.Context, txData *domain.Transaction) error
	DeleteWithBalanceRevert(ctx context.Context, id, userID uuid.UUID) error
}

// TransactionService defines business operations for recording and querying transactions.
type TransactionService interface {
	Create(ctx context.Context, userID uuid.UUID, req domain.CreateTransactionRequest) (*domain.TransactionResponse, error)
	GetByID(ctx context.Context, userID, txID uuid.UUID) (*domain.TransactionResponse, error)
	List(ctx context.Context, userID uuid.UUID, filter domain.TransactionFilter) (*domain.TransactionListResponse, error)
	Update(ctx context.Context, userID, txID uuid.UUID, req domain.UpdateTransactionRequest) (*domain.TransactionResponse, error)
	Delete(ctx context.Context, userID, txID uuid.UUID) error
}
