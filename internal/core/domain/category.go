package domain

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

const (
	CategoryTypeIncome  = "income"
	CategoryTypeExpense = "expense"
)

// Category represents a user-owned transaction category.
type Category struct {
	ID        uuid.UUID `json:"id" db:"id"`
	UserID    uuid.UUID `json:"user_id" db:"user_id"`
	Name      string    `json:"name" db:"name"`
	Type      string    `json:"type" db:"type"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
}

// CreateCategoryRequest represents the payload to create a new category.
type CreateCategoryRequest struct {
	Name string `json:"name" validate:"required,min=1,max=60"`
	Type string `json:"type" validate:"required,oneof=income expense"`
}

// UpdateCategoryRequest represents partial updates for a category.
type UpdateCategoryRequest struct {
	Name *string `json:"name" validate:"omitempty,min=1,max=60"`
	Type *string `json:"type" validate:"omitempty,oneof=income expense"`
}

// CategoryResponse represents category data returned by API endpoints.
type CategoryResponse struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ToResponse maps a Category entity to CategoryResponse.
func (c *Category) ToResponse() CategoryResponse {
	return CategoryResponse{
		ID:        c.ID,
		Name:      c.Name,
		Type:      c.Type,
		CreatedAt: c.CreatedAt,
		UpdatedAt: c.UpdatedAt,
	}
}

var (
	// ErrCategoryNotFound is returned when a category does not exist or is not owned by the caller.
	ErrCategoryNotFound = errors.New("category not found")

	// ErrDuplicateCategory is returned when a category with the same type and name already exists for the user.
	ErrDuplicateCategory = errors.New("category already exists")

	// ErrCategoryInUse is returned when attempting to delete a category referenced by transactions.
	ErrCategoryInUse = errors.New("category is referenced by existing transactions")
)
