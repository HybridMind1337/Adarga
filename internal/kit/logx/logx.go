// Package logx configures structured log/slog loggers with automatic redaction
// of secrets (Discord webhook URLs, API tokens, keys, and authorization values).
package logx

import (
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
)

const redactedMarker = "[REDACTED]"

var (
	discordWebhookPattern = regexp.MustCompile(`https?://(?:[\w-]+\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/[^\s"']+`)
	bearerTokenPattern    = regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]+`)
	licenseKeyQueryRegex  = regexp.MustCompile(`(?i)(license_key|api_key|apikey|key)=([^&\s"']+)`)
)

// Format controls the log output encoding.
type Format uint8

const (
	// FormatText writes human-readable key=value structured logs.
	FormatText Format = iota + 1
	// FormatJSON writes machine-parseable JSON structured logs (recommended for systemd/journald).
	FormatJSON
)

// Options configures the constructed slog.Logger.
type Options struct {
	Output io.Writer
	Level  slog.Leveler
	Format Format
}

// New constructs a structured slog.Logger with secret redaction enabled.
func New(opts Options) *slog.Logger {
	out := opts.Output
	if out == nil {
		out = os.Stderr
	}

	level := opts.Level
	if level == nil {
		level = slog.LevelInfo
	}

	handlerOpts := &slog.HandlerOptions{
		Level:       level,
		ReplaceAttr: redactAttr,
	}

	var handler slog.Handler
	if opts.Format == FormatText {
		handler = slog.NewTextHandler(out, handlerOpts)
	} else {
		handler = slog.NewJSONHandler(out, handlerOpts)
	}

	return slog.New(handler)
}

// RedactString scrubs embedded Discord webhook URLs, bearer tokens, and
// query-embedded API/license keys (e.g. MaxMind license_key, AbuseIPDB key) from s.
func RedactString(s string) string {
	s = discordWebhookPattern.ReplaceAllString(s, redactedMarker)
	s = bearerTokenPattern.ReplaceAllString(s, "Bearer "+redactedMarker)
	s = licenseKeyQueryRegex.ReplaceAllString(s, "$1="+redactedMarker)
	return s
}

func redactAttr(_ []string, a slog.Attr) slog.Attr {
	if isSensitiveKey(a.Key) {
		return slog.String(a.Key, redactedMarker)
	}

	if a.Value.Kind() == slog.KindString {
		return slog.String(a.Key, RedactString(a.Value.String()))
	}

	if a.Value.Kind() == slog.KindAny {
		if err, ok := a.Value.Any().(error); ok && err != nil {
			return slog.String(a.Key, RedactString(err.Error()))
		}
	}

	return a
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	for _, needle := range []string{
		"webhook",
		"token",
		"secret",
		"password",
		"api_key",
		"apikey",
		"authorization",
		"abuseipdb",
		"maxmind",
		"license_key",
		"licensekey",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}

	return false
}
