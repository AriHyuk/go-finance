package rest

import (
	"go-finance/internal/middleware"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// ErrorResponse represents standardized JSON error responses across REST handlers.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func bindJSON(c *gin.Context, log *slog.Logger, dst any) bool {
	if err := c.ShouldBindJSON(dst); err != nil {
		log.Warn("invalid JSON request body", slog.String("path", c.FullPath()))
		c.JSON(http.StatusBadRequest, ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid JSON request body",
		})
		return false
	}
	return true
}

func requireUserID(c *gin.Context) (uuid.UUID, bool) {
	userID, exists := middleware.GetUserIDFromContext(c)
	if !exists || userID == uuid.Nil {
		c.JSON(http.StatusUnauthorized, ErrorResponse{
			Error:   "unauthorized",
			Message: "Authenticated user not found in context",
		})
		return uuid.Nil, false
	}
	return userID, true
}

func parseUUIDParam(c *gin.Context, param string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param(param))
	if err != nil || id == uuid.Nil {
		c.JSON(http.StatusBadRequest, ErrorResponse{
			Error:   "invalid_id",
			Message: "Invalid UUID parameter",
		})
		return uuid.Nil, false
	}
	return id, true
}
