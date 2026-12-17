package port

import (
	"context"
	"go-finance/internal/core/domain"

	"github.com/google/uuid"
)

// CategoryRepository defines persistence operations for user categories.
type CategoryRepository interface {
	Create(ctx context.Context, category *domain.Category) error
	FindByIDAndUserID(ctx context.Context, id, userID uuid.UUID) (*domain.Category, error)
	ListByUserID(ctx context.Context, userID uuid.UUID, categoryType string) ([]domain.Category, error)
	Update(ctx context.Context, category *domain.Category) error
	Delete(ctx context.Context, id, userID uuid.UUID) error
}

// CategoryService defines business operations for managing categories.
type CategoryService interface {
	Create(ctx context.Context, userID uuid.UUID, req domain.CreateCategoryRequest) (*domain.CategoryResponse, error)
	GetByID(ctx context.Context, userID, categoryID uuid.UUID) (*domain.CategoryResponse, error)
	List(ctx context.Context, userID uuid.UUID, categoryType string) ([]domain.CategoryResponse, error)
	Update(ctx context.Context, userID, categoryID uuid.UUID, req domain.UpdateCategoryRequest) (*domain.CategoryResponse, error)
	Delete(ctx context.Context, userID, categoryID uuid.UUID) error
}
