package service_test

import (
	"context"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/service"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

type MockTransactionRepository struct {
	mock.Mock
}

func (m *MockTransactionRepository) CreateWithBalanceUpdate(ctx context.Context, txData *domain.Transaction) error {
	args := m.Called(ctx, txData)
	if args.Error(0) == nil {
		txData.ID = uuid.New()
		txData.CreatedAt = time.Now()
		txData.UpdatedAt = time.Now()
	}
	return args.Error(0)
}

func (m *MockTransactionRepository) FindByIDAndUserID(ctx context.Context, id, userID uuid.UUID) (*domain.Transaction, error) {
	args := m.Called(ctx, id, userID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.Transaction), args.Error(1)
}

func (m *MockTransactionRepository) ListByUserID(ctx context.Context, userID uuid.UUID, filter domain.TransactionFilter) ([]domain.Transaction, int64, error) {
	args := m.Called(ctx, userID, filter)
	if args.Get(0) == nil {
		return nil, 0, args.Error(2)
	}
	return args.Get(0).([]domain.Transaction), args.Get(1).(int64), args.Error(2)
}

func (m *MockTransactionRepository) UpdateMetadata(ctx context.Context, txData *domain.Transaction) error {
	args := m.Called(ctx, txData)
	if args.Error(0) == nil {
		txData.UpdatedAt = time.Now()
	}
	return args.Error(0)
}

func (m *MockTransactionRepository) DeleteWithBalanceRevert(ctx context.Context, id, userID uuid.UUID) error {
	args := m.Called(ctx, id, userID)
	return args.Error(0)
}

func TestTransactionService_Create(t *testing.T) {
	userID := uuid.New()
	walletID := uuid.New()
	targetWalletID := uuid.New()
	categoryID := uuid.New()

	t.Run("creates expense transaction with normalized fields", func(t *testing.T) {
		mockRepo := new(MockTransactionRepository)
		svc := service.NewTransactionService(mockRepo)

		mockRepo.On("CreateWithBalanceUpdate", mock.Anything, mock.MatchedBy(func(tx *domain.Transaction) bool {
			return tx.UserID == userID && tx.Type == "expense" && tx.Amount == 50000 && tx.Description == "Makan siang" && !tx.OccurredAt.IsZero()
		})).Return(nil)

		res, err := svc.Create(context.Background(), userID, domain.CreateTransactionRequest{
			WalletID:    walletID,
			CategoryID:  &categoryID,
			Type:        " EXPENSE ",
			Amount:      50000,
			Description: "  Makan siang ",
		})

		assert.NoError(t, err)
		assert.Equal(t, "expense", res.Type)
		assert.Equal(t, int64(50000), res.Amount)
		assert.Equal(t, "Makan siang", res.Description)
		mockRepo.AssertExpectations(t)
	})

	t.Run("creates transfer transaction between different wallets", func(t *testing.T) {
		mockRepo := new(MockTransactionRepository)
		svc := service.NewTransactionService(mockRepo)

		mockRepo.On("CreateWithBalanceUpdate", mock.Anything, mock.MatchedBy(func(tx *domain.Transaction) bool {
			return tx.Type == "transfer" && tx.TargetWalletID != nil && *tx.TargetWalletID == targetWalletID && tx.CategoryID == nil
		})).Return(nil)

		res, err := svc.Create(context.Background(), userID, domain.CreateTransactionRequest{
			WalletID:       walletID,
			TargetWalletID: &targetWalletID,
			Type:           "transfer",
			Amount:         200000,
		})

		assert.NoError(t, err)
		assert.Equal(t, targetWalletID, *res.TargetWalletID)
		mockRepo.AssertExpectations(t)
	})

	t.Run("rejects invalid shapes, same-wallet transfer, and non-positive amount", func(t *testing.T) {
		mockRepo := new(MockTransactionRepository)
		svc := service.NewTransactionService(mockRepo)

		// Same wallet transfer
		_, err := svc.Create(context.Background(), userID, domain.CreateTransactionRequest{
			WalletID:       walletID,
			TargetWalletID: &walletID,
			Type:           "transfer",
			Amount:         10000,
		})
		assert.ErrorIs(t, err, domain.ErrSameWalletTransfer)

		// Transfer with category_id
		_, err = svc.Create(context.Background(), userID, domain.CreateTransactionRequest{
			WalletID:       walletID,
			TargetWalletID: &targetWalletID,
			CategoryID:     &categoryID,
			Type:           "transfer",
			Amount:         10000,
		})
		assert.ErrorIs(t, err, domain.ErrValidationFailed)

		// Expense without category_id
		_, err = svc.Create(context.Background(), userID, domain.CreateTransactionRequest{
			WalletID: walletID,
			Type:     "expense",
			Amount:   10000,
		})
		assert.ErrorIs(t, err, domain.ErrValidationFailed)

		// Amount <= 0
		_, err = svc.Create(context.Background(), userID, domain.CreateTransactionRequest{
			WalletID:   walletID,
			CategoryID: &categoryID,
			Type:       "income",
			Amount:     0,
		})
		assert.ErrorIs(t, err, domain.ErrValidationFailed)

		mockRepo.AssertNotCalled(t, "CreateWithBalanceUpdate", mock.Anything, mock.Anything)
	})

	t.Run("propagates repository domain errors such as insufficient balance", func(t *testing.T) {
		mockRepo := new(MockTransactionRepository)
		svc := service.NewTransactionService(mockRepo)
		mockRepo.On("CreateWithBalanceUpdate", mock.Anything, mock.Anything).Return(domain.ErrInsufficientBalance)

		res, err := svc.Create(context.Background(), userID, domain.CreateTransactionRequest{
			WalletID:   walletID,
			CategoryID: &categoryID,
			Type:       "expense",
			Amount:     9999999,
		})
		assert.Nil(t, res)
		assert.ErrorIs(t, err, domain.ErrInsufficientBalance)
	})
}

func TestTransactionService_ListUpdateDelete(t *testing.T) {
	userID := uuid.New()
	txID := uuid.New()

	t.Run("applies default pagination and rejects invalid limits or date range", func(t *testing.T) {
		mockRepo := new(MockTransactionRepository)
		svc := service.NewTransactionService(mockRepo)

		mockRepo.On("ListByUserID", mock.Anything, userID, mock.MatchedBy(func(f domain.TransactionFilter) bool {
			return f.Page == 1 && f.Limit == 20
		})).Return([]domain.Transaction{}, int64(0), nil)

		res, err := svc.List(context.Background(), userID, domain.TransactionFilter{})
		assert.NoError(t, err)
		assert.Equal(t, 1, res.Meta.Page)
		assert.Equal(t, 20, res.Meta.Limit)
		assert.Empty(t, res.Transactions)

		_, err = svc.List(context.Background(), userID, domain.TransactionFilter{Limit: 101})
		assert.ErrorIs(t, err, domain.ErrValidationFailed)

		now := time.Now()
		earlier := now.Add(-24 * time.Hour)
		_, err = svc.List(context.Background(), userID, domain.TransactionFilter{StartDate: &now, EndDate: &earlier})
		assert.ErrorIs(t, err, domain.ErrValidationFailed)
	})

	t.Run("updates metadata only and rejects empty patch", func(t *testing.T) {
		mockRepo := new(MockTransactionRepository)
		svc := service.NewTransactionService(mockRepo)

		_, err := svc.Update(context.Background(), userID, txID, domain.UpdateTransactionRequest{})
		assert.ErrorIs(t, err, domain.ErrValidationFailed)

		existing := &domain.Transaction{ID: txID, UserID: userID, Type: "expense", Amount: 50000, Description: "Old"}
		mockRepo.On("FindByIDAndUserID", mock.Anything, txID, userID).Return(existing, nil)
		mockRepo.On("UpdateMetadata", mock.Anything, mock.MatchedBy(func(tx *domain.Transaction) bool {
			return tx.Description == "Updated note" && tx.Amount == 50000
		})).Return(nil)

		desc := "  Updated note "
		res, err := svc.Update(context.Background(), userID, txID, domain.UpdateTransactionRequest{Description: &desc})
		assert.NoError(t, err)
		assert.Equal(t, "Updated note", res.Description)
		assert.Equal(t, int64(50000), res.Amount)
	})

	t.Run("deletes transaction via DeleteWithBalanceRevert", func(t *testing.T) {
		mockRepo := new(MockTransactionRepository)
		svc := service.NewTransactionService(mockRepo)

		mockRepo.On("DeleteWithBalanceRevert", mock.Anything, txID, userID).Return(nil).Once()
		assert.NoError(t, svc.Delete(context.Background(), userID, txID))

		mockRepo.On("DeleteWithBalanceRevert", mock.Anything, txID, userID).Return(domain.ErrInsufficientBalance).Once()
		assert.ErrorIs(t, svc.Delete(context.Background(), userID, txID), domain.ErrInsufficientBalance)
	})
}
