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

type MockCategoryRepository struct {
	mock.Mock
}

func (m *MockCategoryRepository) Create(ctx context.Context, category *domain.Category) error {
	args := m.Called(ctx, category)
	if args.Error(0) == nil {
		category.ID = uuid.New()
		category.CreatedAt = time.Now()
		category.UpdatedAt = time.Now()
	}
	return args.Error(0)
}

func (m *MockCategoryRepository) FindByIDAndUserID(ctx context.Context, id, userID uuid.UUID) (*domain.Category, error) {
	args := m.Called(ctx, id, userID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*domain.Category), args.Error(1)
}

func (m *MockCategoryRepository) ListByUserID(ctx context.Context, userID uuid.UUID, categoryType string) ([]domain.Category, error) {
	args := m.Called(ctx, userID, categoryType)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]domain.Category), args.Error(1)
}

func (m *MockCategoryRepository) Update(ctx context.Context, category *domain.Category) error {
	args := m.Called(ctx, category)
	if args.Error(0) == nil {
		category.UpdatedAt = time.Now()
	}
	return args.Error(0)
}

func (m *MockCategoryRepository) Delete(ctx context.Context, id, userID uuid.UUID) error {
	args := m.Called(ctx, id, userID)
	return args.Error(0)
}

func TestCategoryService(t *testing.T) {
	userID := uuid.New()
	catID := uuid.New()

	t.Run("creates category with normalized name and type", func(t *testing.T) {
		mockRepo := new(MockCategoryRepository)
		svc := service.NewCategoryService(mockRepo)
		mockRepo.On("Create", mock.Anything, mock.MatchedBy(func(c *domain.Category) bool {
			return c.UserID == userID && c.Name == "Makan & Minum" && c.Type == "expense"
		})).Return(nil)

		res, err := svc.Create(context.Background(), userID, domain.CreateCategoryRequest{
			Name: "  Makan & Minum ",
			Type: " EXPENSE ",
		})

		assert.NoError(t, err)
		assert.Equal(t, "Makan & Minum", res.Name)
		assert.Equal(t, "expense", res.Type)
	})

	t.Run("rejects invalid category type on create and list filter", func(t *testing.T) {
		mockRepo := new(MockCategoryRepository)
		svc := service.NewCategoryService(mockRepo)

		res1, err1 := svc.Create(context.Background(), userID, domain.CreateCategoryRequest{Name: "Bonus", Type: "transfer"})
		assert.Nil(t, res1)
		assert.ErrorIs(t, err1, domain.ErrValidationFailed)

		res2, err2 := svc.List(context.Background(), userID, "invalid")
		assert.Nil(t, res2)
		assert.ErrorIs(t, err2, domain.ErrValidationFailed)
	})

	t.Run("lists categories filtered by type", func(t *testing.T) {
		mockRepo := new(MockCategoryRepository)
		svc := service.NewCategoryService(mockRepo)
		mockRepo.On("ListByUserID", mock.Anything, userID, "income").Return([]domain.Category{
			{ID: catID, UserID: userID, Name: "Gaji", Type: "income"},
		}, nil)

		res, err := svc.List(context.Background(), userID, " INCOME ")
		assert.NoError(t, err)
		assert.Len(t, res, 1)
		assert.Equal(t, "Gaji", res[0].Name)
	})

	t.Run("updates category partially", func(t *testing.T) {
		mockRepo := new(MockCategoryRepository)
		svc := service.NewCategoryService(mockRepo)

		existing := &domain.Category{ID: catID, UserID: userID, Name: "Food", Type: "expense"}
		mockRepo.On("FindByIDAndUserID", mock.Anything, catID, userID).Return(existing, nil)
		mockRepo.On("Update", mock.Anything, mock.MatchedBy(func(c *domain.Category) bool {
			return c.Name == "Dining" && c.Type == "expense"
		})).Return(nil)

		newName := " Dining "
		res, err := svc.Update(context.Background(), userID, catID, domain.UpdateCategoryRequest{Name: &newName})
		assert.NoError(t, err)
		assert.Equal(t, "Dining", res.Name)
	})

	t.Run("deletes category and handles ErrCategoryNotFound", func(t *testing.T) {
		mockRepo := new(MockCategoryRepository)
		svc := service.NewCategoryService(mockRepo)

		mockRepo.On("Delete", mock.Anything, catID, userID).Return(domain.ErrCategoryNotFound)
		err := svc.Delete(context.Background(), userID, catID)
		assert.ErrorIs(t, err, domain.ErrCategoryNotFound)
	})
}
