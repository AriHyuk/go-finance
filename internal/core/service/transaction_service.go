package service

import (
	"context"
	"fmt"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/port"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
)

const (
	defaultPage  = 1
	defaultLimit = 20
	maxLimit     = 100
)

type transactionService struct {
	txRepo    port.TransactionRepository
	validator *validator.Validate
}

// NewTransactionService constructs a TransactionService backed by TransactionRepository.
func NewTransactionService(txRepo port.TransactionRepository) port.TransactionService {
	return &transactionService{
		txRepo:    txRepo,
		validator: validator.New(),
	}
}

func (s *transactionService) Create(ctx context.Context, userID uuid.UUID, req domain.CreateTransactionRequest) (*domain.TransactionResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	req.Type = strings.ToLower(strings.TrimSpace(req.Type))
	req.Description = strings.TrimSpace(req.Description)

	if err := validateInput(s.validator, req); err != nil {
		return nil, err
	}
	if req.WalletID == uuid.Nil {
		return nil, fmt.Errorf("%w: wallet_id must not be nil", domain.ErrValidationFailed)
	}

	if err := validateTransactionShape(req); err != nil {
		return nil, err
	}

	occurredAt := time.Now().UTC()
	if req.OccurredAt != nil {
		if req.OccurredAt.IsZero() {
			return nil, fmt.Errorf("%w: occurred_at must be a valid timestamp", domain.ErrValidationFailed)
		}
		occurredAt = req.OccurredAt.UTC()
	}

	txData := &domain.Transaction{
		UserID:         userID,
		WalletID:       req.WalletID,
		TargetWalletID: req.TargetWalletID,
		CategoryID:     req.CategoryID,
		Type:           req.Type,
		Amount:         req.Amount,
		Description:    req.Description,
		OccurredAt:     occurredAt,
	}

	if err := s.txRepo.CreateWithBalanceUpdate(ctx, txData); err != nil {
		return nil, err
	}

	res := txData.ToResponse()
	return &res, nil
}

func validateTransactionShape(req domain.CreateTransactionRequest) error {
	if req.Type == domain.TransactionTypeTransfer {
		if req.TargetWalletID == nil || *req.TargetWalletID == uuid.Nil {
			return fmt.Errorf("%w: target_wallet_id is required for transfers", domain.ErrValidationFailed)
		}
		if req.CategoryID != nil {
			return fmt.Errorf("%w: category_id must not be set for transfers", domain.ErrValidationFailed)
		}
		if *req.TargetWalletID == req.WalletID {
			return domain.ErrSameWalletTransfer
		}
		return nil
	}

	if req.CategoryID == nil || *req.CategoryID == uuid.Nil {
		return fmt.Errorf("%w: category_id is required for income and expense transactions", domain.ErrValidationFailed)
	}
	if req.TargetWalletID != nil {
		return fmt.Errorf("%w: target_wallet_id is only allowed for transfers", domain.ErrValidationFailed)
	}
	return nil
}

func (s *transactionService) GetByID(ctx context.Context, userID, txID uuid.UUID) (*domain.TransactionResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	txData, err := s.txRepo.FindByIDAndUserID(ctx, txID, userID)
	if err != nil {
		return nil, err
	}

	res := txData.ToResponse()
	return &res, nil
}

func (s *transactionService) List(ctx context.Context, userID uuid.UUID, filter domain.TransactionFilter) (*domain.TransactionListResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	filter.Type = strings.ToLower(strings.TrimSpace(filter.Type))
	if filter.Type != "" &&
		filter.Type != domain.TransactionTypeIncome &&
		filter.Type != domain.TransactionTypeExpense &&
		filter.Type != domain.TransactionTypeTransfer {
		return nil, fmt.Errorf("%w: type must be income, expense, or transfer", domain.ErrValidationFailed)
	}
	if filter.WalletID != nil && *filter.WalletID == uuid.Nil {
		return nil, fmt.Errorf("%w: invalid wallet_id filter", domain.ErrValidationFailed)
	}
	if filter.CategoryID != nil && *filter.CategoryID == uuid.Nil {
		return nil, fmt.Errorf("%w: invalid category_id filter", domain.ErrValidationFailed)
	}
	if filter.StartDate != nil && filter.EndDate != nil && filter.StartDate.After(*filter.EndDate) {
		return nil, fmt.Errorf("%w: start_date must be before or equal to end_date", domain.ErrValidationFailed)
	}

	if filter.Page == 0 {
		filter.Page = defaultPage
	} else if filter.Page < 0 {
		return nil, fmt.Errorf("%w: page must be positive", domain.ErrValidationFailed)
	}

	if filter.Limit == 0 {
		filter.Limit = defaultLimit
	} else if filter.Limit < 0 || filter.Limit > maxLimit {
		return nil, fmt.Errorf("%w: limit must be between 1 and %d", domain.ErrValidationFailed, maxLimit)
	}

	items, total, err := s.txRepo.ListByUserID(ctx, userID, filter)
	if err != nil {
		return nil, err
	}

	responses := make([]domain.TransactionResponse, 0, len(items))
	for i := range items {
		responses = append(responses, items[i].ToResponse())
	}

	return &domain.TransactionListResponse{
		Transactions: responses,
		Meta: domain.PaginationMeta{
			Page:  filter.Page,
			Limit: filter.Limit,
			Total: total,
		},
	}, nil
}

func (s *transactionService) Update(ctx context.Context, userID, txID uuid.UUID, req domain.UpdateTransactionRequest) (*domain.TransactionResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}
	if req.Description == nil && req.OccurredAt == nil {
		return nil, fmt.Errorf("%w: at least one field (description or occurred_at) must be provided", domain.ErrValidationFailed)
	}

	req.Description = trimPtr(req.Description)
	if err := validateInput(s.validator, req); err != nil {
		return nil, err
	}
	if req.OccurredAt != nil && req.OccurredAt.IsZero() {
		return nil, fmt.Errorf("%w: occurred_at must be a valid timestamp", domain.ErrValidationFailed)
	}

	txData, err := s.txRepo.FindByIDAndUserID(ctx, txID, userID)
	if err != nil {
		return nil, err
	}

	if req.Description != nil {
		txData.Description = *req.Description
	}
	if req.OccurredAt != nil {
		txData.OccurredAt = req.OccurredAt.UTC()
	}

	if err := s.txRepo.UpdateMetadata(ctx, txData); err != nil {
		return nil, err
	}

	res := txData.ToResponse()
	return &res, nil
}

func (s *transactionService) Delete(ctx context.Context, userID, txID uuid.UUID) error {
	if userID == uuid.Nil {
		return domain.ErrUnauthorized
	}
	return s.txRepo.DeleteWithBalanceRevert(ctx, txID, userID)
}
