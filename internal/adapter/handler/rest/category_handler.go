package rest

import (
	"errors"
	"go-finance/internal/core/domain"
	"go-finance/internal/core/port"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
)

// CategoryHandler handles HTTP requests for category endpoints.
type CategoryHandler struct {
	categoryService port.CategoryService
	log             *slog.Logger
}

// NewCategoryHandler constructs a CategoryHandler.
func NewCategoryHandler(categoryService port.CategoryService, log *slog.Logger) *CategoryHandler {
	if log == nil {
		log = slog.Default()
	}
	return &CategoryHandler{
		categoryService: categoryService,
		log:             log,
	}
}

func (h *CategoryHandler) Create(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	var req domain.CreateCategoryRequest
	if !bindJSON(c, h.log, &req) {
		return
	}

	category, err := h.categoryService.Create(c.Request.Context(), userID, req)
	if err != nil {
		h.handleError(c, "create category", err)
		return
	}

	c.JSON(http.StatusCreated, category)
}

func (h *CategoryHandler) List(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	categoryType := c.Query("type")
	categories, err := h.categoryService.List(c.Request.Context(), userID, categoryType)
	if err != nil {
		h.handleError(c, "list categories", err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"categories": categories})
}

func (h *CategoryHandler) GetByID(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	categoryID, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}

	category, err := h.categoryService.GetByID(c.Request.Context(), userID, categoryID)
	if err != nil {
		h.handleError(c, "get category", err)
		return
	}

	c.JSON(http.StatusOK, category)
}

func (h *CategoryHandler) Update(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	categoryID, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}

	var req domain.UpdateCategoryRequest
	if !bindJSON(c, h.log, &req) {
		return
	}

	category, err := h.categoryService.Update(c.Request.Context(), userID, categoryID, req)
	if err != nil {
		h.handleError(c, "update category", err)
		return
	}

	c.JSON(http.StatusOK, category)
}

func (h *CategoryHandler) Delete(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	categoryID, ok := parseUUIDParam(c, "id")
	if !ok {
		return
	}

	if err := h.categoryService.Delete(c.Request.Context(), userID, categoryID); err != nil {
		h.handleError(c, "delete category", err)
		return
	}

	c.Status(http.StatusNoContent)
}

func (h *CategoryHandler) handleError(c *gin.Context, action string, err error) {
	switch {
	case errors.Is(err, domain.ErrValidationFailed):
		c.JSON(http.StatusBadRequest, ErrorResponse{
			Error:   "validation_failed",
			Message: "Validation failed. Please check your category fields.",
		})
	case errors.Is(err, domain.ErrCategoryNotFound):
		c.JSON(http.StatusNotFound, ErrorResponse{
			Error:   "category_not_found",
			Message: "Category not found",
		})
	case errors.Is(err, domain.ErrDuplicateCategory):
		c.JSON(http.StatusConflict, ErrorResponse{
			Error:   "duplicate_category",
			Message: "Category with this name and type already exists",
		})
	case errors.Is(err, domain.ErrCategoryInUse):
		c.JSON(http.StatusConflict, ErrorResponse{
			Error:   "category_in_use",
			Message: "Category cannot be deleted while referenced by transactions",
		})
	case errors.Is(err, domain.ErrUnauthorized):
		c.JSON(http.StatusUnauthorized, ErrorResponse{
			Error:   "unauthorized",
			Message: "Unauthorized",
		})
	default:
		h.log.Error("category operation failed", slog.String("action", action), slog.Any("error", err))
		c.JSON(http.StatusInternalServerError, ErrorResponse{
			Error:   "internal_error",
			Message: "Failed to process category request",
		})
	}
}
