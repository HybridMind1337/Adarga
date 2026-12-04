package logx_test

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/hybridmind1337/adarga/internal/kit/logx"
)

func TestLoggerRedactsSecretsAndWebhooks(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := logx.New(logx.Options{
		Output: &buf,
		Level:  slog.LevelDebug,
		Format: logx.FormatJSON,
	})

	fakeWebhook := "https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz"
	logger.Error("delivery failed",
		"webhook_url", fakeWebhook,
		"api_key", "super-secret-key",
		"abuseipdb_key", "abuse-secret-998877",
		"maxmind_license", "mm-license-xyz987",
		"download_url", "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-ASN&license_key=mm-url-secret-123&suffix=tar.gz",
		"detail", "POST "+fakeWebhook+" failed",
		"err", errors.New("upstream rejected Bearer topsecret123"),
		"host", "vps-eu-01",
	)

	out := buf.String()
	for _, leaked := range []string{
		"AbCdEfGhIjKlMnOpQrStUvWxYz",
		"super-secret-key",
		"abuse-secret-998877",
		"mm-license-xyz987",
		"mm-url-secret-123",
		"topsecret123",
	} {
		if strings.Contains(out, leaked) {
			t.Fatalf("sensitive string %q leaked into log output: %s", leaked, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in output: %s", out)
	}
	if !strings.Contains(out, "vps-eu-01") {
		t.Fatalf("expected non-sensitive field host to be preserved: %s", out)
	}
}

func TestLoggerRespectsLevelAndTextFormat(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := logx.New(logx.Options{
		Output: &buf,
		Level:  slog.LevelWarn,
		Format: logx.FormatText,
	})

	logger.Info("ignored info")
	logger.Warn("visible warning", "component", "store")

	out := buf.String()
	if strings.Contains(out, "ignored info") {
		t.Fatalf("info log should have been filtered out")
	}
	if !strings.Contains(out, "visible warning") || !strings.Contains(out, "component=store") {
		t.Fatalf("unexpected text output: %s", out)
	}
}
