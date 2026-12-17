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

type walletService struct {
	walletRepo port.WalletRepository
	validator  *validator.Validate
}

// NewWalletService constructs a WalletService backed by WalletRepository.
func NewWalletService(walletRepo port.WalletRepository) port.WalletService {
	return &walletService{
		walletRepo: walletRepo,
		validator:  validator.New(),
	}
}

func (s *walletService) Create(ctx context.Context, userID uuid.UUID, req domain.CreateWalletRequest) (*domain.WalletResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Type = strings.ToLower(strings.TrimSpace(req.Type))
	req.Currency = strings.ToUpper(strings.TrimSpace(req.Currency))
	if req.Currency == "" {
		req.Currency = domain.DefaultCurrency
	}

	if err := validateInput(s.validator, req); err != nil {
		return nil, err
	}

	wallet := &domain.Wallet{
		UserID:   userID,
		Name:     req.Name,
		Type:     req.Type,
		Currency: req.Currency,
		Balance:  req.InitialBalance,
	}

	if err := s.walletRepo.Create(ctx, wallet); err != nil {
		return nil, err
	}

	res := wallet.ToResponse()
	return &res, nil
}

func (s *walletService) GetByID(ctx context.Context, userID, walletID uuid.UUID) (*domain.WalletResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	wallet, err := s.walletRepo.FindByIDAndUserID(ctx, walletID, userID)
	if err != nil {
		return nil, err
	}

	res := wallet.ToResponse()
	return &res, nil
}

func (s *walletService) List(ctx context.Context, userID uuid.UUID) ([]domain.WalletResponse, error) {
	if userID == uuid.Nil {
		return nil, domain.ErrUnauthorized
	}

	wallets, err := s.walletRepo.ListByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}

	responses := make([]domain.WalletResponse, 0, len(wallets))
	for i := range wallets {
		responses = append(responses, wallets[i].ToResponse())
	}
	return responses, nil
}

func (s *walletService) Update(ctx context.Context, userID, walletID uuid.UUID, req domain.UpdateWalletRequest) (*domain.WalletResponse, error) {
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

	wallet, err := s.walletRepo.FindByIDAndUserID(ctx, walletID, userID)
	if err != nil {
		return nil, err
	}

	if req.Name != nil {
		wallet.Name = *req.Name
	}
	if req.Type != nil {
		wallet.Type = *req.Type
	}

	if err := s.walletRepo.Update(ctx, wallet); err != nil {
		return nil, err
	}

	res := wallet.ToResponse()
	return &res, nil
}

func (s *walletService) Delete(ctx context.Context, userID, walletID uuid.UUID) error {
	if userID == uuid.Nil {
		return domain.ErrUnauthorized
	}
	return s.walletRepo.Delete(ctx, walletID, userID)
}
