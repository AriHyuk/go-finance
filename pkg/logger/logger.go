package logger

import (
	"io"
	"log/slog"
	"os"
)

// New creates a configured *slog.Logger (JSON in production, text in development).
func New(isProduction bool) *slog.Logger {
	return NewWithWriter(os.Stdout, isProduction)
}

// NewWithWriter creates a configured *slog.Logger writing to w.
func NewWithWriter(w io.Writer, isProduction bool) *slog.Logger {
	opts := &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}
	if !isProduction {
		opts.Level = slog.LevelDebug
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
