package main

import (
	"context"
	"errors"
	"go-finance/internal/adapter/handler/rest"
	"go-finance/internal/adapter/repository/postgres"
	"go-finance/internal/config"
	"go-finance/internal/core/service"
	"go-finance/pkg/database"
	"go-finance/pkg/logger"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.LoadDefault()
	if err != nil {
		slog.Error("failed to load configuration", slog.Any("error", err))
		return err
	}

	log := logger.New(cfg.IsProduction())
	if cfg.IsJWTSecretWeak() {
		log.Warn("JWT_SECRET is shorter than recommended 32 bytes", slog.Int("bytes", len(cfg.JWTSecret)))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dbPool, err := database.NewPostgresConnection(ctx, cfg.DatabaseDSN(), log)
	if err != nil {
		log.Error("failed to connect to database", slog.Any("error", err))
		return err
	}
	defer dbPool.Close()

	// Clean Architecture wiring
	userRepo := postgres.NewUserRepository(dbPool)
	walletRepo := postgres.NewWalletRepository(dbPool)
	categoryRepo := postgres.NewCategoryRepository(dbPool)
	transactionRepo := postgres.NewTransactionRepository(dbPool)
	reportRepo := postgres.NewReportRepository(dbPool)

	authService := service.NewAuthService(userRepo, cfg.JWTSecret, cfg.JWTExpiry)
	walletService := service.NewWalletService(walletRepo)
	categoryService := service.NewCategoryService(categoryRepo)
	transactionService := service.NewTransactionService(transactionRepo)
	reportService := service.NewReportService(reportRepo)

	authHandler := rest.NewAuthHandler(authService, log)
	walletHandler := rest.NewWalletHandler(walletService, log)
	categoryHandler := rest.NewCategoryHandler(categoryService, log)
	transactionHandler := rest.NewTransactionHandler(transactionService, log)
	reportHandler := rest.NewReportHandler(reportService, log)

	router := rest.NewRouter(rest.RouterDeps{
		AuthHandler:        authHandler,
		WalletHandler:      walletHandler,
		CategoryHandler:    categoryHandler,
		TransactionHandler: transactionHandler,
		ReportHandler:      reportHandler,
		AuthService:        authService,
		DB:                 dbPool,
		Log:                log,
		IsProduction:       cfg.IsProduction(),
		TrustedProxies:     cfg.TrustedProxies,
		AuthRateLimitRPM:   cfg.AuthRateLimitRPM,
		AuthRateLimitBurst: cfg.AuthRateLimitBurst,
	})

	srv := &http.Server{
		Addr:              cfg.AppPort,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("server starting", slog.String("addr", cfg.AppPort), slog.String("env", cfg.AppEnv))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Error("server exited with error", slog.Any("error", err))
			return err
		}
		return nil
	case <-ctx.Done():
		log.Info("shutdown signal received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error("graceful shutdown failed", slog.Any("error", err))
		return err
	}

	log.Info("server stopped gracefully")
	return nil
}
