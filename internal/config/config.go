// Package config provides minimal runtime configuration for Adarga (Discord
// webhook URLs, optional API keys, and file paths). All operational detection
// and response thresholds remain zero-config in internal/defaults/.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hybridmind1337/adarga/internal/defaults"
)

const (
	// DefaultConfigPath is the standard Linux configuration file location.
	DefaultConfigPath = "/etc/adarga/config.json"
	// DefaultForensicsDir is the default directory for rotated incident PCAP dumps.
	DefaultForensicsDir = "/var/lib/adarga/pcaps"
)

// DiscordConfig holds optional per-channel Discord webhook URLs and layout mode.
type DiscordConfig struct {
	CriticalURL  string `json:"critical_url,omitempty"`
	WarningURL   string `json:"warning_url,omitempty"`
	InfoURL      string `json:"info_url,omitempty"`
	LegacyEmbeds bool   `json:"legacy_embeds,omitempty"`
}

// TelegramConfig holds optional Telegram Bot API credentials for alert delivery.
type TelegramConfig struct {
	BotToken string `json:"bot_token,omitempty"`
	ChatID   string `json:"chat_id,omitempty"`
}

// WebhookConfig holds optional generic JSON webhook URL and HMAC-SHA256 signing secret.
type WebhookConfig struct {
	URL    string `json:"url,omitempty"`
	Secret string `json:"secret,omitempty"`
}

// CloudflareConfig holds optional Cloudflare API credentials for L7 edge auto-escalation.
type CloudflareConfig struct {
	APIToken string `json:"api_token,omitempty"`
	ZoneID   string `json:"zone_id,omitempty"`
}

// FleetConfig configures optional multi-VPS Fleet Hub synchronization.
type FleetConfig struct {
	HubURL       string `json:"hub_url,omitempty"`
	Token        string `json:"token,omitempty"`
	NodeName     string `json:"node_name,omitempty"`
	Group        string `json:"group,omitempty"`
	ShareBans    bool   `json:"share_bans,omitempty"`
	SyncInterval int    `json:"sync_interval_seconds,omitempty"`
}

// UpstreamConfig configures optional Level 5 datacenter / provider upstream
// mitigation hooks (Hetzner Cloud Firewall, ExaBGP RTBH pipe, or scrubbing webhook).
type UpstreamConfig struct {
	HetznerToken      string `json:"hetzner_token,omitempty"`
	HetznerFirewallID string `json:"hetzner_firewall_id,omitempty"`
	ExaBGPPipePath    string `json:"exabgp_pipe_path,omitempty"`
	BGPCommunity      string `json:"bgp_community,omitempty"`
	ScrubWebhookURL   string `json:"scrub_webhook_url,omitempty"`
	ScrubWebhookKey   string `json:"scrub_webhook_key,omitempty"`
}

// Config captures minimal operator-supplied settings with zero mandatory tuning knobs.
type Config struct {
	StorePath              string           `json:"store_path,omitempty"`
	SocketPath             string           `json:"socket_path,omitempty"`
	MetricsAddr            string           `json:"metrics_addr,omitempty"`
	ForensicsDir           string           `json:"forensics_dir,omitempty"`
	ReleaseURL             string           `json:"release_url,omitempty"`
	AbuseIPDBAPIKey        string           `json:"abuseipdb_api_key,omitempty"`
	GeoIPASNPath           string           `json:"geoip_asn_path,omitempty"`
	GeoIPCountryPath       string           `json:"geoip_country_path,omitempty"`
	ProtectedPorts         []uint16         `json:"protected_ports,omitempty"`
	DisableSubnetExpansion bool             `json:"disable_subnet_expansion,omitempty"`
	ForceGenericXDP        bool             `json:"force_generic_xdp,omitempty"`
	ForceAFPacket          bool             `json:"force_af_packet,omitempty"`
	ObserveOnly            bool             `json:"observe_only,omitempty"`
	Discord                DiscordConfig    `json:"discord"`
	Telegram               TelegramConfig   `json:"telegram"`
	Webhook                WebhookConfig    `json:"webhook"`
	Cloudflare             CloudflareConfig `json:"cloudflare"`
	Upstream               UpstreamConfig   `json:"upstream"`
	Fleet                  FleetConfig      `json:"fleet"`
}

// Default returns a zero-config Config populated with safe Linux defaults.
func Default() Config {
	return Config{
		StorePath:    defaults.DefaultStorePath,
		SocketPath:   defaults.ControlSocketPath,
		MetricsAddr:  defaults.MetricsListenAddr,
		ForensicsDir: DefaultForensicsDir,
	}
}

// Load reads JSON config from path (if it exists), fills missing defaults, and
// applies ADARGA_* environment variable overrides. A missing config file is NOT an error.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return Config{}, fmt.Errorf("read config %q: %w", path, err)
			}
		} else if strings.TrimSpace(string(raw)) != "" {
			if unmarshalErr := json.Unmarshal(raw, &cfg); unmarshalErr != nil {
				return Config{}, fmt.Errorf("parse config %q: %w", path, unmarshalErr)
			}
		}
	}

	applyEnvOverrides(&cfg)
	applyMissingDefaults(&cfg)
	return cfg, nil
}

func applyEnvOverrides(cfg *Config) {
	setIfEnv(&cfg.StorePath, "ADARGA_DB_PATH")
	setIfEnv(&cfg.SocketPath, "ADARGA_SOCKET_PATH")
	setIfEnv(&cfg.MetricsAddr, "ADARGA_METRICS_ADDR")
	setIfEnv(&cfg.ForensicsDir, "ADARGA_FORENSICS_DIR")
	setIfEnv(&cfg.ReleaseURL, "ADARGA_RELEASE_URL")
	setIfEnv(&cfg.AbuseIPDBAPIKey, "ADARGA_ABUSEIPDB_KEY")
	setIfEnv(&cfg.Discord.CriticalURL, "ADARGA_DISCORD_CRITICAL")
	setIfEnv(&cfg.Discord.WarningURL, "ADARGA_DISCORD_WARNING")
	setIfEnv(&cfg.Discord.InfoURL, "ADARGA_DISCORD_INFO")
	setIfEnv(&cfg.Telegram.BotToken, "ADARGA_TELEGRAM_BOT_TOKEN")
	setIfEnv(&cfg.Telegram.ChatID, "ADARGA_TELEGRAM_CHAT_ID")
	setIfEnv(&cfg.Webhook.URL, "ADARGA_WEBHOOK_URL")
	setIfEnv(&cfg.Webhook.Secret, "ADARGA_WEBHOOK_SECRET")
	setIfEnv(&cfg.GeoIPASNPath, "ADARGA_GEOIP_ASN_PATH")
	setIfEnv(&cfg.GeoIPCountryPath, "ADARGA_GEOIP_COUNTRY_PATH")
	setIfEnv(&cfg.Cloudflare.APIToken, "ADARGA_CLOUDFLARE_TOKEN")
	setIfEnv(&cfg.Cloudflare.ZoneID, "ADARGA_CLOUDFLARE_ZONE_ID")
	setIfEnv(&cfg.Fleet.HubURL, "ADARGA_FLEET_HUB_URL")
	setIfEnv(&cfg.Fleet.Token, "ADARGA_FLEET_TOKEN")
	setIfEnv(&cfg.Fleet.NodeName, "ADARGA_FLEET_NODE_NAME")
	setIfEnv(&cfg.Fleet.Group, "ADARGA_FLEET_GROUP")
	setIfEnv(&cfg.Upstream.HetznerToken, "ADARGA_HETZNER_TOKEN")
	setIfEnv(&cfg.Upstream.HetznerFirewallID, "ADARGA_HETZNER_FIREWALL_ID")
	setIfEnv(&cfg.Upstream.ExaBGPPipePath, "ADARGA_EXABGP_PIPE")
	setIfEnv(&cfg.Upstream.BGPCommunity, "ADARGA_BGP_COMMUNITY")
	setIfEnv(&cfg.Upstream.ScrubWebhookURL, "ADARGA_UPSTREAM_WEBHOOK_URL")
	setIfEnv(&cfg.Upstream.ScrubWebhookKey, "ADARGA_UPSTREAM_WEBHOOK_SECRET")
}

func setIfEnv(dst *string, envKey string) {
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		*dst = v
	}
}

func applyMissingDefaults(cfg *Config) {
	def := Default()
	if cfg.StorePath == "" {
		cfg.StorePath = def.StorePath
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = def.SocketPath
	}
	if cfg.MetricsAddr == "" {
		cfg.MetricsAddr = def.MetricsAddr
	}
	if cfg.ForensicsDir == "" {
		cfg.ForensicsDir = def.ForensicsDir
	}
}
