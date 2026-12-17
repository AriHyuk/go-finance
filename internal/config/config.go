package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/viper"
)

const (
	defaultAppEnv             = "development"
	defaultAppPort            = ":8080"
	defaultDBHost             = "localhost"
	defaultDBPort             = "5432"
	defaultJWTExpiryMinutes   = 15
	defaultAuthRateLimitRPM   = 10
	defaultAuthRateLimitBurst = 5
	minRecommendedSecretLen   = 32
)

// Config holds application configuration loaded from environment variables and optional .env files.
type Config struct {
	AppEnv             string
	AppPort            string
	DBHost             string
	DBPort             string
	DBUser             string
	DBPassword         string
	DBName             string
	DBSSLMode          string
	JWTSecret          string
	JWTExpiry          time.Duration
	TrustedProxies     []string
	AuthRateLimitRPM   int
	AuthRateLimitBurst int
}

// LoadDefault reads configuration from ".env" (if present) and environment variables.
func LoadDefault() (*Config, error) {
	return Load(".env")
}

// Load reads configuration from the given env file path (optional if absent) and environment variables.
func Load(envPath string) (*Config, error) {
	v := viper.New()
	v.AutomaticEnv()

	if envPath != "" {
		v.SetConfigFile(envPath)
		if err := v.ReadInConfig(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("failed to read config file %q: %w", envPath, err)
		}
	}

	appEnv := firstNonEmpty(v.GetString("APP_ENV"), defaultAppEnv)
	appPort := normalizePort(v.GetString("APP_PORT"))

	dbHost := firstNonEmpty(v.GetString("DB_HOST"), defaultDBHost)
	dbPort := firstNonEmpty(v.GetString("DB_PORT"), defaultDBPort)
	dbUser := firstNonEmpty(v.GetString("DB_USER"), v.GetString("POSTGRES_USER"))
	dbPassword := firstNonEmpty(v.GetString("DB_PASSWORD"), v.GetString("POSTGRES_PASSWORD"))
	dbName := firstNonEmpty(v.GetString("DB_NAME"), v.GetString("POSTGRES_DB"))
	dbSSLMode := strings.TrimSpace(v.GetString("DB_SSLMODE"))

	jwtSecret := strings.TrimSpace(v.GetString("JWT_SECRET"))
	if jwtSecret == "" {
		return nil, errors.New("JWT_SECRET is required")
	}
	if dbUser == "" {
		return nil, errors.New("DB_USER (or POSTGRES_USER) is required")
	}
	if dbName == "" {
		return nil, errors.New("DB_NAME (or POSTGRES_DB) is required")
	}

	jwtExpiryMinutes, err := parsePositiveInt(v.GetString("JWT_EXPIRY_MINUTES"), defaultJWTExpiryMinutes, "JWT_EXPIRY_MINUTES")
	if err != nil {
		return nil, err
	}
	authRateRPM, err := parsePositiveInt(v.GetString("AUTH_RATE_LIMIT_RPM"), defaultAuthRateLimitRPM, "AUTH_RATE_LIMIT_RPM")
	if err != nil {
		return nil, err
	}
	authRateBurst, err := parsePositiveInt(v.GetString("AUTH_RATE_LIMIT_BURST"), defaultAuthRateLimitBurst, "AUTH_RATE_LIMIT_BURST")
	if err != nil {
		return nil, err
	}

	return &Config{
		AppEnv:             appEnv,
		AppPort:            appPort,
		DBHost:             dbHost,
		DBPort:             dbPort,
		DBUser:             dbUser,
		DBPassword:         dbPassword,
		DBName:             dbName,
		DBSSLMode:          dbSSLMode,
		JWTSecret:          jwtSecret,
		JWTExpiry:          time.Duration(jwtExpiryMinutes) * time.Minute,
		TrustedProxies:     parseCSV(v.GetString("TRUSTED_PROXIES")),
		AuthRateLimitRPM:   authRateRPM,
		AuthRateLimitBurst: authRateBurst,
	}, nil
}

// DatabaseDSN returns a URL-encoded PostgreSQL connection string.
func (c *Config) DatabaseDSN() string {
	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(c.DBUser, c.DBPassword),
		Host:   net.JoinHostPort(c.DBHost, c.DBPort),
		Path:   c.DBName,
	}
	if c.DBSSLMode != "" {
		q := url.Values{}
		q.Set("sslmode", c.DBSSLMode)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// IsProduction reports whether the application runs in production mode.
func (c *Config) IsProduction() bool {
	env := strings.ToLower(strings.TrimSpace(c.AppEnv))
	return env == "production" || env == "prod"
}

// IsJWTSecretWeak reports whether JWT_SECRET is shorter than the recommended 32 bytes.
func (c *Config) IsJWTSecretWeak() bool {
	return len(c.JWTSecret) < minRecommendedSecretLen
}

func firstNonEmpty(values ...string) string {
	for _, val := range values {
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func normalizePort(raw string) string {
	port := strings.TrimSpace(raw)
	if port == "" {
		return defaultAppPort
	}
	if !strings.Contains(port, ":") {
		return ":" + port
	}
	return port
}

func parsePositiveInt(raw string, defaultVal int, key string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultVal, nil
	}

	val, err := strconv.Atoi(trimmed)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("invalid %s %q: must be a positive integer", key, raw)
	}
	return val, nil
}

func parseCSV(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if item := strings.TrimSpace(p); item != "" {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
