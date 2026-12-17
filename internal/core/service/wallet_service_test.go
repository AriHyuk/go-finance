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

type MockWalletRepository struct {
	mock.Mock
}

func (m *MockWalletRepository) Create(ctx context.Context, wallet *domain.Wallet) error {
	args := m.Called(ctx, wallet)
	if args.Error(0) == nil {
		wallet.ID = uuid.New()
		wallet.CreatedAt = time.Now()
		wallet.UpdatedAt = time.Now()
	}
	return args.Error(0)
}

func (m *MockWalletRepository) FindByIDAndUserID(ctx context.Context, id, userID uuid.UUID) (*domain.Wallet, error) {
	args := m.Called(ctx, id, userID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.Wallet), args.Error(1)
}

func (m *MockWalletRepository) ListByUserID(ctx context.Context, userID uuid.UUID) ([]domain.Wallet, error) {
	args := m.Called(ctx, userID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]domain.Wallet), args.Error(1)
}

func (m *MockWalletRepository) Update(ctx context.Context, wallet *domain.Wallet) error {
	args := m.Called(ctx, wallet)
	if args.Error(0) == nil {
		wallet.UpdatedAt = time.Now()
	}
	return args.Error(0)
}

func (m *MockWalletRepository) Delete(ctx context.Context, id, userID uuid.UUID) error {
	args := m.Called(ctx, id, userID)
	return args.Error(0)
}

func TestWalletService_Create(t *testing.T) {
	userID := uuid.New()

	t.Run("creates wallet with default IDR currency and normalized fields", func(t *testing.T) {
		mockRepo := new(MockWalletRepository)
		svc := service.NewWalletService(mockRepo)

		mockRepo.On("Create", mock.Anything, mock.MatchedBy(func(w *domain.Wallet) bool {
			return w.UserID == userID && w.Name == "BCA Utama" && w.Type == "bank" && w.Currency == "IDR" && w.Balance == 500000
		})).Return(nil)

		res, err := svc.Create(context.Background(), userID, domain.CreateWalletRequest{
			Name:           "  BCA Utama ",
			Type:           " BANK ",
			InitialBalance: 500000,
		})

		assert.NoError(t, err)
		assert.NotNil(t, res)
		assert.Equal(t, "BCA Utama", res.Name)
		assert.Equal(t, "bank", res.Type)
		assert.Equal(t, "IDR", res.Currency)
		assert.Equal(t, int64(500000), res.Balance)
		mockRepo.AssertExpectations(t)
	})

	t.Run("fails validation for negative initial balance or invalid type", func(t *testing.T) {
		mockRepo := new(MockWalletRepository)
		svc := service.NewWalletService(mockRepo)

		res1, err1 := svc.Create(context.Background(), userID, domain.CreateWalletRequest{
			Name:           "Cash",
			Type:           "cash",
			InitialBalance: -100,
		})
		assert.Nil(t, res1)
		assert.ErrorIs(t, err1, domain.ErrValidationFailed)

		res2, err2 := svc.Create(context.Background(), userID, domain.CreateWalletRequest{
			Name: "Crypto",
			Type: "crypto",
		})
		assert.Nil(t, res2)
		assert.ErrorIs(t, err2, domain.ErrValidationFailed)
		mockRepo.AssertNotCalled(t, "Create", mock.Anything, mock.Anything)
	})

	t.Run("returns ErrDuplicateWalletName on duplicate", func(t *testing.T) {
		mockRepo := new(MockWalletRepository)
		svc := service.NewWalletService(mockRepo)
		mockRepo.On("Create", mock.Anything, mock.Anything).Return(domain.ErrDuplicateWalletName)

		res, err := svc.Create(context.Background(), userID, domain.CreateWalletRequest{
			Name: "Cash",
			Type: "cash",
		})
		assert.Nil(t, res)
		assert.ErrorIs(t, err, domain.ErrDuplicateWalletName)
	})

	t.Run("rejects nil userID", func(t *testing.T) {
		svc := service.NewWalletService(new(MockWalletRepository))
		res, err := svc.Create(context.Background(), uuid.Nil, domain.CreateWalletRequest{Name: "Cash", Type: "cash"})
		assert.Nil(t, res)
		assert.ErrorIs(t, err, domain.ErrUnauthorized)
	})
}

func TestWalletService_ReadUpdateDelete(t *testing.T) {
	userID := uuid.New()
	walletID := uuid.New()

	t.Run("lists empty slice instead of nil", func(t *testing.T) {
		mockRepo := new(MockWalletRepository)
		svc := service.NewWalletService(mockRepo)
		mockRepo.On("ListByUserID", mock.Anything, userID).Return([]domain.Wallet{}, nil)

		res, err := svc.List(context.Background(), userID)
		assert.NoError(t, err)
		assert.NotNil(t, res)
		assert.Empty(t, res)
	})

	t.Run("gets wallet scoped by userID", func(t *testing.T) {
		mockRepo := new(MockWalletRepository)
		svc := service.NewWalletService(mockRepo)
		mockRepo.On("FindByIDAndUserID", mock.Anything, walletID, userID).Return(&domain.Wallet{
			ID: walletID, UserID: userID, Name: "GoPay", Type: "ewallet", Currency: "IDR", Balance: 150000,
		}, nil)

		res, err := svc.GetByID(context.Background(), userID, walletID)
		assert.NoError(t, err)
		assert.Equal(t, walletID, res.ID)
		assert.Equal(t, int64(150000), res.Balance)
	})

	t.Run("updates wallet name without altering balance", func(t *testing.T) {
		mockRepo := new(MockWalletRepository)
		svc := service.NewWalletService(mockRepo)

		existing := &domain.Wallet{
			ID: walletID, UserID: userID, Name: "Old Name", Type: "cash", Currency: "IDR", Balance: 250000,
		}
		mockRepo.On("FindByIDAndUserID", mock.Anything, walletID, userID).Return(existing, nil)
		mockRepo.On("Update", mock.Anything, mock.MatchedBy(func(w *domain.Wallet) bool {
			return w.Name == "New Name" && w.Type == "cash" && w.Balance == 250000
		})).Return(nil)

		newName := "  New Name "
		res, err := svc.Update(context.Background(), userID, walletID, domain.UpdateWalletRequest{Name: &newName})
		assert.NoError(t, err)
		assert.Equal(t, "New Name", res.Name)
		assert.Equal(t, int64(250000), res.Balance)
	})

	t.Run("rejects empty update payload and whitespace name", func(t *testing.T) {
		svc := service.NewWalletService(new(MockWalletRepository))

		_, err1 := svc.Update(context.Background(), userID, walletID, domain.UpdateWalletRequest{})
		assert.ErrorIs(t, err1, domain.ErrValidationFailed)

		blank := "   "
		_, err2 := svc.Update(context.Background(), userID, walletID, domain.UpdateWalletRequest{Name: &blank})
		assert.ErrorIs(t, err2, domain.ErrValidationFailed)
	})

	t.Run("deletes wallet or propagates ErrWalletInUse", func(t *testing.T) {
		mockRepo := new(MockWalletRepository)
		svc := service.NewWalletService(mockRepo)
		mockRepo.On("Delete", mock.Anything, walletID, userID).Return(nil).Once()
		assert.NoError(t, svc.Delete(context.Background(), userID, walletID))

		mockRepo.On("Delete", mock.Anything, walletID, userID).Return(domain.ErrWalletInUse).Once()
		assert.ErrorIs(t, svc.Delete(context.Background(), userID, walletID), domain.ErrWalletInUse)
	})
}
