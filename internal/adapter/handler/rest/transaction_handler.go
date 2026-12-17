package rest

import (
	"errors"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/port"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// TransactionHandler handles HTTP requests for financial transactions.
type TransactionHandler struct {
	txService port.TransactionService
	log       *slog.Logger
}

// NewTransactionHandler constructs a TransactionHandler.
func NewTransactionHandler(txService port.TransactionService, log *slog.Logger) *TransactionHandler {
	if log == nil {
		log = slog.Default()
	}
	return &TransactionHandler{
		txService: txService,
		log:       log,
	}
}

func (h *TransactionHandler) Create(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	var req domain.CreateTransactionRequest
	if !bindJSON(c, h.log, &req) {
		return
	}

	res, err := h.txService.Create(c.Request.Context(), userID, req)
	if err != nil {
		h.handleError(c, "create transaction", err)
		return
	}

	c.JSON(http.StatusCreated, res)
}

func (h *TransactionHandler) List(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	filter, ok := parseTransactionFilter(c)
	if !ok {
		return
	}

	res, err := h.txService.List(c.Request.Context(), userID, filter)
	if err != nil {
		h.handleError(c, "list transactions", err)
		return
	}

	c.JSON(http.StatusOK, res)
}

func (h *TransactionHandler) GetByID(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	txID, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}

	res, err := h.txService.GetByID(c.Request.Context(), userID, txID)
	if err != nil {
		h.handleError(c, "get transaction", err)
		return
	}

	c.JSON(http.StatusOK, res)
}

func (h *TransactionHandler) Update(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	txID, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}

	var req domain.UpdateTransactionRequest
	if !bindJSON(c, h.log, &req) {
		return
	}

	res, err := h.txService.Update(c.Request.Context(), userID, txID, req)
	if err != nil {
		h.handleError(c, "update transaction", err)
		return
	}

	c.JSON(http.StatusOK, res)
}

func (h *TransactionHandler) Delete(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	txID, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}

	if err := h.txService.Delete(c.Request.Context(), userID, txID); err != nil {
		h.handleError(c, "delete transaction", err)
		return
	}

	c.Status(http.StatusNoContent)
}

func parseTransactionFilter(c *gin.Context) (domain.TransactionFilter, bool) {
	var filter domain.TransactionFilter
	filter.Type = c.Query("type")

	if raw := c.Query("wallet_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{Error: "validation_failed", Message: "Invalid wallet_id query parameter"})
			return filter, false
		}
		filter.WalletID = &id
	}
	if raw := c.Query("category_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{Error: "validation_failed", Message: "Invalid category_id query parameter"})
			return filter, false
		}
		filter.CategoryID = &id
	}
	if raw := c.Query("start_date"); raw != "" {
		t, err := parseQueryTime(raw, false)
		if err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{Error: "validation_failed", Message: "Invalid start_date format (expected RFC3339 or YYYY-MM-DD)"})
			return filter, false
		}
		filter.StartDate = &t
	}
	if raw := c.Query("end_date"); raw != "" {
		t, err := parseQueryTime(raw, true)
		if err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{Error: "validation_failed", Message: "Invalid end_date format (expected RFC3339 or YYYY-MM-DD)"})
			return filter, false
		}
		filter.EndDate = &t
	}
	if raw := c.Query("page"); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{Error: "validation_failed", Message: "Invalid page query parameter"})
			return filter, false
		}
		filter.Page = p
	}
	if raw := c.Query("limit"); raw != "" {
		l, err := strconv.Atoi(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{Error: "validation_failed", Message: "Invalid limit query parameter"})
			return filter, false
		}
		filter.Limit = l
	}

	return filter, true
}

func parseQueryTime(raw string, endOfDay bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), nil
	}
	d, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return time.Time{}, err
	}
	if endOfDay {
		return d.UTC().Add(24*time.Hour - time.Nanosecond), nil
	}
	return d.UTC(), nil
}

func (h *TransactionHandler) handleError(c *gin.Context, action string, err error) {
	switch {
	case errors.Is(err, domain.ErrValidationFailed):
		c.JSON(http.StatusBadRequest, ErrorResponse{
			Error:   "validation_failed",
			Message: "Validation failed. Please check your transaction fields.",
		})
	case errors.Is(err, domain.ErrSameWalletTransfer):
		c.JSON(http.StatusBadRequest, ErrorResponse{
			Error:   "same_wallet_transfer",
			Message: "Source and target wallets must be different",
		})
	case errors.Is(err, domain.ErrCurrencyMismatch):
		c.JSON(http.StatusBadRequest, ErrorResponse{
			Error:   "currency_mismatch",
			Message: "Source and target wallets must use the same currency",
		})
	case errors.Is(err, domain.ErrCategoryTypeMismatch):
		c.JSON(http.StatusBadRequest, ErrorResponse{
			Error:   "category_type_mismatch",
			Message: "Category type does not match transaction type",
		})
	case errors.Is(err, domain.ErrWalletNotFound):
		c.JSON(http.StatusNotFound, ErrorResponse{
			Error:   "wallet_not_found",
			Message: "Wallet not found",
		})
	case errors.Is(err, domain.ErrCategoryNotFound):
		c.JSON(http.StatusNotFound, ErrorResponse{
			Error:   "category_not_found",
			Message: "Category not found",
		})
	case errors.Is(err, domain.ErrTransactionNotFound):
		c.JSON(http.StatusNotFound, ErrorResponse{
			Error:   "transaction_not_found",
			Message: "Transaction not found",
		})
	case errors.Is(err, domain.ErrInsufficientBalance):
		c.JSON(http.StatusUnprocessableEntity, ErrorResponse{
			Error:   "insufficient_balance",
			Message: "Insufficient wallet balance for this operation",
		})
	case errors.Is(err, domain.ErrUnauthorized):
		c.JSON(http.StatusUnauthorized, ErrorResponse{
			Error:   "unauthorized",
			Message: "Unauthorized",
		})
	default:
		h.log.Error("transaction operation failed", slog.String("action", action), slog.Any("error", err))
		c.JSON(http.StatusInternalServerError, ErrorResponse{
			Error:   "internal_error",
			Message: "Failed to process transaction request",
		})
	}
}
