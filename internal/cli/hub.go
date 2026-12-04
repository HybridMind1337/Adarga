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

func newHubCmd(out io.Writer) *cobra.Command {
	var (
		listenAddr string
		token      string
		dbPath     string
		jsonLogs   bool
	)

	cmd := &cobra.Command{
		Use:   "hub",
		Short: "Run the Multi-VPS Fleet Hub server and embedded SOC Web Dashboard",
		Long: "Start the Adarga Multi-VPS Fleet Hub to collect live telemetry, synchronize " +
			"TTL-bounded bans across multiple VPS nodes, and serve the dark SOC Web Dashboard. " +
			"Set ADARGA_FLEET_TOKEN or --token to authenticate agents and dashboard sessions.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runFleetHub(cmd.Context(), out, listenAddr, token, dbPath, jsonLogs)
		},
	}

	cmd.Flags().StringVar(&listenAddr, "listen", fleet.DefaultHubListenAddr, "HTTP listen address for Fleet Hub API and SOC Web Dashboard")
	cmd.Flags().StringVar(&token, "token", "", "shared Bearer authentication token (or set ADARGA_FLEET_TOKEN)")
	cmd.Flags().StringVar(&dbPath, "db", defaultHubDBPath, "bbolt database path for persisting active fleet bans (empty disables persistence)")
	cmd.Flags().BoolVar(&jsonLogs, "json-logs", false, "emit structured JSON logs")
	return cmd
}

func runFleetHub(parentCtx context.Context, out io.Writer, listenAddr, token, dbPath string, jsonLogs bool) error {
	if strings.TrimSpace(token) == "" {
		token = strings.TrimSpace(os.Getenv("ADARGA_FLEET_TOKEN"))
	}
	if token == "" {
		return fmt.Errorf("missing fleet auth token: pass --token or set ADARGA_FLEET_TOKEN")
	}

	var handler slog.Handler
	if jsonLogs {
		handler = slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo})
	} else {
		handler = slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo})
	}

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var st *store.Store
	if strings.TrimSpace(dbPath) != "" {
		opened, err := store.Open(ctx, dbPath, store.Options{})
		if err != nil {
			return fmt.Errorf("open fleet hub store: %w", err)
		}
		defer func() { _ = opened.Close() }()
		st = opened
	}

	hub, err := fleet.NewHub(ctx, fleet.HubOptions{
		ListenAddr: listenAddr,
		Token:      token,
		Version:    Version,
		Store:      st,
		Logger:     slog.New(handler),
	})
	if err != nil {
		return err
	}
	return hub.ListenAndServe(ctx)
}
