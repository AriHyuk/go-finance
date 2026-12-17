package config_test

import (
	"go-finance/internal/config"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad(t *testing.T) {
	t.Run("loads POSTGRES_* fallbacks and defaults when DB_* is unset", func(t *testing.T) {
		t.Setenv("APP_ENV", "")
		t.Setenv("APP_PORT", "")
		t.Setenv("DB_HOST", "")
		t.Setenv("DB_PORT", "")
		t.Setenv("DB_USER", "")
		t.Setenv("DB_PASSWORD", "")
		t.Setenv("DB_NAME", "")
		t.Setenv("DB_SSLMODE", "")
		t.Setenv("POSTGRES_USER", "finance_user")
		t.Setenv("POSTGRES_PASSWORD", "p@ss:word/1")
		t.Setenv("POSTGRES_DB", "go_finance_db")
		t.Setenv("JWT_SECRET", "12345678901234567890123456789012")
		t.Setenv("JWT_EXPIRY_MINUTES", "")

		cfg, err := config.Load(filepath.Join(t.TempDir(), "missing.env"))
		require.NoError(t, err)

		assert.Equal(t, "development", cfg.AppEnv)
		assert.Equal(t, ":8080", cfg.AppPort)
		assert.Equal(t, "localhost", cfg.DBHost)
		assert.Equal(t, "5432", cfg.DBPort)
		assert.Equal(t, "finance_user", cfg.DBUser)
		assert.Equal(t, "p@ss:word/1", cfg.DBPassword)
		assert.Equal(t, "go_finance_db", cfg.DBName)
		assert.Equal(t, 15*time.Minute, cfg.JWTExpiry)
		assert.Nil(t, cfg.TrustedProxies)
		assert.Equal(t, 10, cfg.AuthRateLimitRPM)
		assert.Equal(t, 5, cfg.AuthRateLimitBurst)
		assert.False(t, cfg.IsProduction())
		assert.False(t, cfg.IsJWTSecretWeak())
		assert.Equal(t, "postgres://finance_user:p%40ss%3Aword%2F1@localhost:5432/go_finance_db", cfg.DatabaseDSN())
	})

	t.Run("prefers DB_* over POSTGRES_* and normalizes port without colon", func(t *testing.T) {
		t.Setenv("APP_ENV", "production")
		t.Setenv("APP_PORT", "9090")
		t.Setenv("DB_HOST", "db_finance")
		t.Setenv("DB_PORT", "5433")
		t.Setenv("DB_USER", "app_user")
		t.Setenv("DB_PASSWORD", "app_pass")
		t.Setenv("DB_NAME", "app_db")
		t.Setenv("DB_SSLMODE", "require")
		t.Setenv("POSTGRES_USER", "ignored_user")
		t.Setenv("POSTGRES_DB", "ignored_db")
		t.Setenv("JWT_SECRET", "short-secret")
		t.Setenv("JWT_EXPIRY_MINUTES", "45")
		t.Setenv("TRUSTED_PROXIES", "127.0.0.1, 10.0.0.0/8")
		t.Setenv("AUTH_RATE_LIMIT_RPM", "20")
		t.Setenv("AUTH_RATE_LIMIT_BURST", "8")

		cfg, err := config.Load("")
		require.NoError(t, err)

		assert.Equal(t, ":9090", cfg.AppPort)
		assert.Equal(t, "app_user", cfg.DBUser)
		assert.Equal(t, "app_db", cfg.DBName)
		assert.Equal(t, 45*time.Minute, cfg.JWTExpiry)
		assert.Equal(t, []string{"127.0.0.1", "10.0.0.0/8"}, cfg.TrustedProxies)
		assert.Equal(t, 20, cfg.AuthRateLimitRPM)
		assert.Equal(t, 8, cfg.AuthRateLimitBurst)
		assert.True(t, cfg.IsProduction())
		assert.True(t, cfg.IsJWTSecretWeak())
		assert.Equal(t, "postgres://app_user:app_pass@db_finance:5433/app_db?sslmode=require", cfg.DatabaseDSN())
	})

	t.Run("reads values from .env file", func(t *testing.T) {
		envFile := filepath.Join(t.TempDir(), ".env")
		content := "APP_PORT=:8081\nPOSTGRES_USER=envuser\nPOSTGRES_PASSWORD=envpass\nPOSTGRES_DB=envdb\nJWT_SECRET=secret-from-file-1234567890123456\nJWT_EXPIRY_MINUTES=30\n"
		require.NoError(t, os.WriteFile(envFile, []byte(content), 0o600))

		t.Setenv("APP_PORT", "")
		t.Setenv("DB_USER", "")
		t.Setenv("DB_PASSWORD", "")
		t.Setenv("DB_NAME", "")
		t.Setenv("POSTGRES_USER", "")
		t.Setenv("POSTGRES_PASSWORD", "")
		t.Setenv("POSTGRES_DB", "")
		t.Setenv("JWT_SECRET", "")
		t.Setenv("JWT_EXPIRY_MINUTES", "")

		cfg, err := config.Load(envFile)
		require.NoError(t, err)

		assert.Equal(t, ":8081", cfg.AppPort)
		assert.Equal(t, "envuser", cfg.DBUser)
		assert.Equal(t, "envdb", cfg.DBName)
		assert.Equal(t, 30*time.Minute, cfg.JWTExpiry)
	})

	t.Run("fails when JWT_SECRET is missing", func(t *testing.T) {
		t.Setenv("JWT_SECRET", "")
		t.Setenv("DB_USER", "user")
		t.Setenv("DB_NAME", "db")

		cfg, err := config.Load("")
		assert.Nil(t, cfg)
		assert.ErrorContains(t, err, "JWT_SECRET")
	})

	t.Run("fails when JWT_EXPIRY_MINUTES is invalid or non-positive", func(t *testing.T) {
		t.Setenv("JWT_SECRET", "12345678901234567890123456789012")
		t.Setenv("DB_USER", "user")
		t.Setenv("DB_NAME", "db")

		for _, invalid := range []string{"0", "-5", "abc"} {
			t.Setenv("JWT_EXPIRY_MINUTES", invalid)
			cfg, err := config.Load("")
			assert.Nil(t, cfg)
			assert.ErrorContains(t, err, "JWT_EXPIRY_MINUTES")
		}
	})
}
