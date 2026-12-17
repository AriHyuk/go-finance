package service

import (
	"fmt"
	"go-finance/internal/core/domain"
	"strings"

	"github.com/go-playground/validator/v10"
)

func trimPtr(s *string) *string {
	if s == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*s)
	return &trimmed
}

func trimLowerPtr(s *string) *string {
	if s == nil {
		return nil
	}
	trimmed := strings.ToLower(strings.TrimSpace(*s))
	return &trimmed
}

func validateInput(v *validator.Validate, input any) error {
	if err := v.Struct(input); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrValidationFailed, err)
	}
	return nil
}
