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
)

// ReportHandler handles HTTP requests for financial reporting endpoints.
type ReportHandler struct {
	reportService port.ReportService
	log           *slog.Logger
}

// NewReportHandler constructs a ReportHandler.
func NewReportHandler(reportService port.ReportService, log *slog.Logger) *ReportHandler {
	if log == nil {
		log = slog.Default()
	}
	return &ReportHandler{
		reportService: reportService,
		log:           log,
	}
}

func (h *ReportHandler) Summary(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	var startDate, endDate *time.Time
	if raw := c.Query("start_date"); raw != "" {
		t, err := parseQueryTime(raw, false)
		if err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{Error: "validation_failed", Message: "Invalid start_date format (expected RFC3339 or YYYY-MM-DD)"})
			return
		}
		startDate = &t
	}
	if raw := c.Query("end_date"); raw != "" {
		t, err := parseQueryTime(raw, true)
		if err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{Error: "validation_failed", Message: "Invalid end_date format (expected RFC3339 or YYYY-MM-DD)"})
			return
		}
		endDate = &t
	}

	currency := c.Query("currency")
	res, err := h.reportService.GetSummary(c.Request.Context(), userID, startDate, endDate, currency)
	if err != nil {
		h.handleError(c, "summary report", err)
		return
	}

	c.JSON(http.StatusOK, res)
}

func (h *ReportHandler) Monthly(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	year := 0
	if raw := c.Query("year"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, ErrorResponse{Error: "validation_failed", Message: "Invalid year query parameter"})
			return
		}
		year = parsed
	}

	currency := c.Query("currency")
	res, err := h.reportService.GetMonthly(c.Request.Context(), userID, year, currency)
	if err != nil {
		h.handleError(c, "monthly report", err)
		return
	}

	c.JSON(http.StatusOK, res)
}

func (h *ReportHandler) handleError(c *gin.Context, action string, err error) {
	switch {
	case errors.Is(err, domain.ErrValidationFailed):
		c.JSON(http.StatusBadRequest, ErrorResponse{
			Error:   "validation_failed",
			Message: "Validation failed. Please check your report query parameters.",
		})
	case errors.Is(err, domain.ErrUnauthorized):
		c.JSON(http.StatusUnauthorized, ErrorResponse{
			Error:   "unauthorized",
			Message: "Unauthorized",
		})
	default:
		h.log.Error("report operation failed", slog.String("action", action), slog.Any("error", err))
		c.JSON(http.StatusInternalServerError, ErrorResponse{
			Error:   "internal_error",
			Message: "Failed to generate financial report",
		})
	}
}
