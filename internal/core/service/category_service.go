package service

import (
	"context"
	"fmt"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/port"
	"strings"

	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
)

type categoryService struct {
	categoryRepo port.CategoryRepository
	validator    *validator.Validate
}

// NewCategoryService constructs a CategoryService backed by CategoryRepository.
func NewCategoryService(categoryRepo port.CategoryRepository) port.CategoryService {
	return &categoryService{
		categoryRepo: categoryRepo,
		validator:    validator.New(),
	}
}

func (s *categoryService) Create(ctx context.Context, userID uuid.UUID, req domain.CreateCategoryRequest) (*domain.CategoryResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Type = strings.ToLower(strings.TrimSpace(req.Type))

	if err := validateInput(s.validator, req); err != nil {
		return nil, err
	}

	category := &domain.Category{
		UserID: userID,
		Name:   req.Name,
		Type:   req.Type,
	}

	if err := s.categoryRepo.Create(ctx, category); err != nil {
		return nil, err
	}

	res := category.ToResponse()
	return &res, nil
}

func (s *categoryService) GetByID(ctx context.Context, userID, categoryID uuid.UUID) (*domain.CategoryResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	category, err := s.categoryRepo.FindByIDAndUserID(ctx, categoryID, userID)
	if err != nil {
		return nil, err
	}

	res := category.ToResponse()
	return &res, nil
}

func (s *categoryService) List(ctx context.Context, userID uuid.UUID, categoryType string) ([]domain.CategoryResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	normalizedType := strings.ToLower(strings.TrimSpace(categoryType))
	if normalizedType != "" && normalizedType != domain.CategoryTypeIncome && normalizedType != domain.CategoryTypeExpense {
		return nil, fmt.Errorf("%w: type filter must be income or expense", domain.ErrValidationFailed)
	}

	categories, err := s.categoryRepo.ListByUserID(ctx, userID, normalizedType)
	if err != nil {
		return nil, err
	}

	responses := make([]domain.CategoryResponse, 0, len(categories))
	for i := range categories {
		responses = append(responses, categories[i].ToResponse())
	}
	return responses, nil
}

func (s *categoryService) Update(ctx context.Context, userID, categoryID uuid.UUID, req domain.UpdateCategoryRequest) (*domain.CategoryResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}
	if req.Name == nil && req.Type == nil {
		return nil, fmt.Errorf("%w: at least one field (name or type) must be provided", domain.ErrValidationFailed)
	}

	req.Name = trimPtr(req.Name)
	req.Type = trimLowerPtr(req.Type)

	if err := validateInput(s.validator, req); err != nil {
		return nil, err
	}

	category, err := s.categoryRepo.FindByIDAndUserID(ctx, categoryID, userID)
	if err != nil {
		return nil, err
	}

	if req.Name != nil {
		category.Name = *req.Name
	}
	if req.Type != nil {
		category.Type = *req.Type
	}

	if err := s.categoryRepo.Update(ctx, category); err != nil {
		return nil, err
	}

	res := category.ToResponse()
	return &res, nil
}

func (s *categoryService) Delete(ctx context.Context, userID, categoryID uuid.UUID) error {
	if userID == uuid.Nil {
		return domain.ErrUnauthorized
	}
	return s.categoryRepo.Delete(ctx, categoryID, userID)
}
