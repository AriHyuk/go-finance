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

// NewRouter creates and configures the Gin router with all routes and middleware.
func NewRouter(
	authHandler *AuthHandler,
	authService port.AuthService,
	db DBPinger,
	log *slog.Logger,
	isProduction bool,
) *gin.Engine {
	if log == nil {
		log = slog.Default()
	}
	if isProduction {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	// Standard Kubernetes/Docker probes at root
	r.GET("/health", livenessHandler)
	r.GET("/ready", readinessHandler(db, log))

	// ========================================
	// API GROUP - All routes under /api
	// ========================================
	apiGroup := r.Group("/api")
	{
		// Keep /api/health for backward compatibility without leaking internal DB errors
		apiGroup.GET("/health", readinessHandler(db, log))

		// ========================================
		// PUBLIC ROUTES (No Authentication)
		// ========================================
		authGroup := apiGroup.Group("/auth")
		{
			authGroup.POST("/register", authHandler.Register)
			authGroup.POST("/login", authHandler.Login)
		}

		// ========================================
		// PROTECTED ROUTES (Require JWT)
		// ========================================
		protectedGroup := apiGroup.Group("")
		protectedGroup.Use(middleware.JWTGuard(authService))
		{
			protectedGroup.GET("/protected", func(c *gin.Context) {
				userID, exists := middleware.GetUserIDFromContext(c)
				if !exists {
					c.JSON(http.StatusUnauthorized, gin.H{
						"error":   "unauthorized",
						"message": "User ID not found in context",
					})
					return
				}

				c.JSON(http.StatusOK, gin.H{
					"message": "This is a protected endpoint",
					"user_id": userID.String(),
				})
			})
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
