package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hybridmind1337/adarga/internal/config"
	"github.com/hybridmind1337/adarga/internal/defaults"
)

func TestLoadMissingFileAndEnvOverrides(t *testing.T) {
	t.Setenv("ADARGA_DISCORD_CRITICAL", "https://discord.com/api/webhooks/1/env-crit")
	t.Setenv("ADARGA_METRICS_ADDR", "127.0.0.1:9999")

	// Missing file falls back cleanly to zero-config defaults + env overrides.
	cfg, err := config.Load(filepath.Join(t.TempDir(), "does-not-exist.json"))
	if err != nil {
		t.Fatalf("Load missing file failed: %v", err)
	}
	if cfg.StorePath != defaults.DefaultStorePath {
		t.Fatalf("StorePath = %q, want %q", cfg.StorePath, defaults.DefaultStorePath)
	}
	if cfg.Discord.CriticalURL != "https://discord.com/api/webhooks/1/env-crit" || cfg.MetricsAddr != "127.0.0.1:9999" {
		t.Fatalf("env overrides not applied: %+v", cfg)
	}

	// Explicit JSON file values load cleanly while env still overrides.
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	raw := `{"observe_only":true,"discord":{"warning_url":"https://discord.com/api/webhooks/2/file-warn"}}`
	if writeErr := os.WriteFile(cfgPath, []byte(raw), 0o600); writeErr != nil {
		t.Fatalf("write config: %v", writeErr)
	}
	cfg2, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load JSON failed: %v", err)
	}
	if !cfg2.ObserveOnly || cfg2.Discord.WarningURL != "https://discord.com/api/webhooks/2/file-warn" {
		t.Fatalf("JSON fields not loaded: %+v", cfg2)
	}
}
