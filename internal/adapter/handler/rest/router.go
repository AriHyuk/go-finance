package rest

import (
	"context"
	"go-finance/internal/core/port"
	"go-finance/internal/middleware"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
)

// DBPinger abstracts database readiness checks for health probes and testability.
type DBPinger interface {
	Ping(ctx context.Context) error
}

// RouterDeps groups dependencies required to configure the HTTP router.
type RouterDeps struct {
	AuthHandler        *AuthHandler
	WalletHandler      *WalletHandler
	CategoryHandler    *CategoryHandler
	TransactionHandler *TransactionHandler
	ReportHandler      *ReportHandler
	AuthService        port.AuthService
	DB                 DBPinger
	Log                *slog.Logger
	IsProduction       bool
	TrustedProxies     []string
	AuthRateLimitRPM   int
	AuthRateLimitBurst int
}

// NewRouter creates and configures the Gin router with all routes and middleware.
func NewRouter(deps RouterDeps) *gin.Engine {
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}
	if deps.IsProduction {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	if err := r.SetTrustedProxies(deps.TrustedProxies); err != nil {
		log.Warn("invalid TRUSTED_PROXIES configuration; disabling proxy trust", slog.Any("error", err))
		_ = r.SetTrustedProxies(nil)
	}

	// Standard Kubernetes/Docker probes at root
	r.GET("/health", livenessHandler)
	r.GET("/ready", readinessHandler(deps.DB, log))

	// ========================================
	// API GROUP - All routes under /api
	// ========================================
	apiGroup := r.Group("/api")
	{
		// Keep /api/health for backward compatibility without leaking internal DB errors
		apiGroup.GET("/health", readinessHandler(deps.DB, log))

		// ========================================
		// PUBLIC ROUTES (No Authentication)
		// ========================================
		if deps.AuthHandler != nil {
			authGroup := apiGroup.Group("/auth")
			authGroup.Use(middleware.RateLimit(middleware.RateLimiterConfig{
				RequestsPerMinute: deps.AuthRateLimitRPM,
				Burst:             deps.AuthRateLimitBurst,
			}))
			{
				authGroup.POST("/register", deps.AuthHandler.Register)
				authGroup.POST("/login", deps.AuthHandler.Login)
			}
		}

		// ========================================
		// PROTECTED ROUTES (Require JWT)
		// ========================================
		protectedGroup := apiGroup.Group("")
		protectedGroup.Use(middleware.JWTGuard(deps.AuthService))
		{
			protectedGroup.GET("/protected", func(c *gin.Context) {
				userID, exists := middleware.GetUserIDFromContext(c)
				if !exists {
					c.JSON(http.StatusUnauthorized, ErrorResponse{
						Error:   "unauthorized",
						Message: "User ID not found in context",
					})
					return
				}

				c.JSON(http.StatusOK, gin.H{
					"message": "This is a protected endpoint",
					"user_id": userID.String(),
				})
			})

			if deps.WalletHandler != nil {
				walletsGroup := protectedGroup.Group("/wallets")
				{
					walletsGroup.POST("", deps.WalletHandler.Create)
					walletsGroup.GET("", deps.WalletHandler.List)
					walletsGroup.GET("/:id", deps.WalletHandler.GetByID)
					walletsGroup.PATCH("/:id", deps.WalletHandler.Update)
					walletsGroup.DELETE("/:id", deps.WalletHandler.Delete)
				}
			}

			if deps.CategoryHandler != nil {
				categoriesGroup := protectedGroup.Group("/categories")
				{
					categoriesGroup.POST("", deps.CategoryHandler.Create)
					categoriesGroup.GET("", deps.CategoryHandler.List)
					categoriesGroup.GET("/:id", deps.CategoryHandler.GetByID)
					categoriesGroup.PATCH("/:id", deps.CategoryHandler.Update)
					categoriesGroup.DELETE("/:id", deps.CategoryHandler.Delete)
				}
			}

			if deps.TransactionHandler != nil {
				txGroup := protectedGroup.Group("/transactions")
				{
					txGroup.POST("", deps.TransactionHandler.Create)
					txGroup.GET("", deps.TransactionHandler.List)
					txGroup.GET("/:id", deps.TransactionHandler.GetByID)
					txGroup.PATCH("/:id", deps.TransactionHandler.Update)
					txGroup.DELETE("/:id", deps.TransactionHandler.Delete)
				}
			}

			if deps.ReportHandler != nil {
				reportsGroup := protectedGroup.Group("/reports")
				{
					reportsGroup.GET("/summary", deps.ReportHandler.Summary)
					reportsGroup.GET("/monthly", deps.ReportHandler.Monthly)
				}
			}
		}
	}

	return r
}

func livenessHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":  "ok",
		"service": "go-finance",
	})
}

func readinessHandler(db DBPinger, log *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		if db == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"status":   "degraded",
				"database": "disconnected",
				"service":  "go-finance",
			})
			return
		}

		if err := db.Ping(c.Request.Context()); err != nil {
			log.Error("database readiness check failed", slog.Any("error", err))
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"status":   "degraded",
				"database": "disconnected",
				"service":  "go-finance",
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"status":   "ok",
			"database": "connected",
			"service":  "go-finance",
		})
	}
}
