package rest

import (
	"errors"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/port"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
)

// WalletHandler handles HTTP requests for wallet endpoints.
type WalletHandler struct {
	walletService port.WalletService
	log           *slog.Logger
}

// NewWalletHandler constructs a WalletHandler.
func NewWalletHandler(walletService port.WalletService, log *slog.Logger) *WalletHandler {
	if log == nil {
		log = slog.Default()
	}
	return &WalletHandler{
		walletService: walletService,
		log:           log,
	}
}

func (h *WalletHandler) Create(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	var req domain.CreateWalletRequest
	if !bindJSON(c, h.log, &req) {
		return
	}

	wallet, err := h.walletService.Create(c.Request.Context(), userID, req)
	if err != nil {
		h.handleError(c, "create wallet", err)
		return
	}

	c.JSON(http.StatusCreated, wallet)
}

func (h *WalletHandler) List(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	wallets, err := h.walletService.List(c.Request.Context(), userID)
	if err != nil {
		h.handleError(c, "list wallets", err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"wallets": wallets})
}

func (h *WalletHandler) GetByID(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	walletID, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}

	wallet, err := h.walletService.GetByID(c.Request.Context(), userID, walletID)
	if err != nil {
		h.handleError(c, "get wallet", err)
		return
	}

	c.JSON(http.StatusOK, wallet)
}

func (h *WalletHandler) Update(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	walletID, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}

	var req domain.UpdateWalletRequest
	if !bindJSON(c, h.log, &req) {
		return
	}

	wallet, err := h.walletService.Update(c.Request.Context(), userID, walletID, req)
	if err != nil {
		h.handleError(c, "update wallet", err)
		return
	}

	c.JSON(http.StatusOK, wallet)
}

func (h *WalletHandler) Delete(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	walletID, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}

	if err := h.walletService.Delete(c.Request.Context(), userID, walletID); err != nil {
		h.handleError(c, "delete wallet", err)
		return
	}

	c.Status(http.StatusNoContent)
}

func (h *WalletHandler) handleError(c *gin.Context, action string, err error) {
	switch {
	case errors.Is(err, domain.ErrValidationFailed):
		c.JSON(http.StatusBadRequest, ErrorResponse{
			Error:   "validation_failed",
			Message: "Validation failed. Please check your wallet fields.",
		})
	case errors.Is(err, domain.ErrWalletNotFound):
		c.JSON(http.StatusNotFound, ErrorResponse{
			Error:   "wallet_not_found",
			Message: "Wallet not found",
		})
	case errors.Is(err, domain.ErrDuplicateWalletName):
		c.JSON(http.StatusConflict, ErrorResponse{
			Error:   "duplicate_wallet",
			Message: "A wallet with this name already exists",
		})
	case errors.Is(err, domain.ErrWalletInUse):
		c.JSON(http.StatusConflict, ErrorResponse{
			Error:   "wallet_in_use",
			Message: "Wallet cannot be deleted while referenced by transactions",
		})
	case errors.Is(err, domain.ErrUnauthorized):
		c.JSON(http.StatusUnauthorized, ErrorResponse{
			Error:   "unauthorized",
			Message: "Unauthorized",
		})
	default:
		h.log.Error("wallet operation failed", slog.String("action", action), slog.Any("error", err))
		c.JSON(http.StatusInternalServerError, ErrorResponse{
			Error:   "internal_error",
			Message: "Failed to process wallet request",
		})
	}
}
