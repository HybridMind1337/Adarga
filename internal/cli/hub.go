package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/fleet"
	"github.com/hybridmind1337/adarga/internal/store"
)

const defaultHubDBPath = "/var/lib/adarga/hub.db"

type hubCLIFlags struct {
	listenAddr     string
	token          string
	viewerToken    string
	discordWebhook string
	geoIPASN       string
	geoIPCountry   string
	dbPath         string
	jsonLogs       bool
}

func newHubCmd(out io.Writer) *cobra.Command {
	var f hubCLIFlags

	cmd := &cobra.Command{
		Use:   "hub",
		Short: "Run the Multi-VPS Fleet Hub server and embedded SOC Web Dashboard",
		Long: "Start the Adarga Multi-VPS Fleet Hub to collect live telemetry, synchronize " +
			"TTL-bounded bans and fleet whitelist across multiple VPS nodes, run Dead Man's Switch " +
			"offline alerting, and serve the dark SOC Web Dashboard.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runFleetHub(cmd.Context(), out, f)
		},
	}

	cmd.Flags().StringVar(&f.listenAddr, "listen", fleet.DefaultHubListenAddr, "HTTP listen address for Fleet Hub API and SOC Web Dashboard")
	cmd.Flags().StringVar(&f.token, "token", "", "shared admin Bearer token (or set ADARGA_FLEET_TOKEN)")
	cmd.Flags().StringVar(&f.viewerToken, "viewer-token", "", "optional read-only dashboard viewer token (or set ADARGA_FLEET_VIEWER_TOKEN)")
	cmd.Flags().StringVar(&f.discordWebhook, "discord-webhook", "", "optional Discord webhook URL for Hub Dead Man's Switch offline alerts (or set ADARGA_HUB_DISCORD_URL)")
	cmd.Flags().StringVar(&f.geoIPASN, "geoip-asn", "", "optional MaxMind GeoLite2-ASN.mmdb path (or set ADARGA_GEOIP_ASN_PATH)")
	cmd.Flags().StringVar(&f.geoIPCountry, "geoip-country", "", "optional MaxMind GeoLite2-Country.mmdb path (or set ADARGA_GEOIP_COUNTRY_PATH)")
	cmd.Flags().StringVar(&f.dbPath, "db", defaultHubDBPath, "bbolt database path for persisting fleet state (empty disables persistence)")
	cmd.Flags().BoolVar(&f.jsonLogs, "json-logs", false, "emit structured JSON logs")
	return cmd
}

func runFleetHub(parentCtx context.Context, out io.Writer, f hubCLIFlags) error {
	token := envFallback(f.token, "ADARGA_FLEET_TOKEN")
	if token == "" {
		return fmt.Errorf("missing fleet auth token: pass --token or set ADARGA_FLEET_TOKEN")
	}

	var handler slog.Handler
	if f.jsonLogs {
		handler = slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo})
	} else {
		handler = slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo})
	}

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var st *store.Store
	if strings.TrimSpace(f.dbPath) != "" {
		opened, err := store.Open(ctx, f.dbPath, store.Options{})
		if err != nil {
			return fmt.Errorf("open fleet hub store: %w", err)
		}
		defer func() { _ = opened.Close() }()
		st = opened
	}

	hub, err := fleet.NewHub(ctx, fleet.HubOptions{
		ListenAddr:        f.listenAddr,
		Token:             token,
		ViewerToken:       envFallback(f.viewerToken, "ADARGA_FLEET_VIEWER_TOKEN"),
		Version:           Version,
		DiscordWebhookURL: envFallback(f.discordWebhook, "ADARGA_HUB_DISCORD_URL"),
		GeoIPASNPath:      envFallback(f.geoIPASN, "ADARGA_GEOIP_ASN_PATH"),
		GeoIPCountryPath:  envFallback(f.geoIPCountry, "ADARGA_GEOIP_COUNTRY_PATH"),
		Store:             st,
		Logger:            slog.New(handler),
	})
	if err != nil {
		return err
	}
	return hub.ListenAndServe(ctx)
}

func envFallback(flagVal, envKey string) string {
	if s := strings.TrimSpace(flagVal); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv(envKey))
}
