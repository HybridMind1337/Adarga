package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/config"
)

const (
	joinDirPerm          = 0o700
	joinFilePerm         = 0o600
	defaultJoinIntervalS = 15
)

type joinOptions struct {
	hubURL     string
	token      string
	nodeName   string
	group      string
	configPath string
	shareBans  bool
	intervalS  int
	noRestart  bool
	leave      bool
}

func newJoinCmd(out io.Writer) *cobra.Command {
	var opts joinOptions

	cmd := &cobra.Command{
		Use:   "join",
		Short: "Connect (or detach) this VPS agent to an Adarga Multi-VPS Fleet Hub",
		Long: "Configure /etc/adarga/config.json with Fleet Hub credentials while preserving " +
			"all existing Discord, Cloudflare, and GeoIP settings, enforce 0600 permissions, " +
			"and restart adarga.service so this VPS appears in the Fleet SOC Dashboard.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runJoin(cmd.Context(), out, opts)
		},
	}

	cmd.Flags().StringVar(&opts.hubURL, "hub", "", "Fleet Hub URL (e.g. http://10.0.0.1:9478 or https://hub.example.com)")
	cmd.Flags().StringVar(&opts.token, "token", "", "shared Fleet Hub Bearer token (or set ADARGA_FLEET_TOKEN)")
	cmd.Flags().StringVar(&opts.nodeName, "name", "", "display name for this VPS node (defaults to system hostname)")
	cmd.Flags().StringVar(&opts.group, "group", "", "optional tenant/location group tag (e.g. BG-Sofia, DE-Falkenstein, client-acme)")
	cmd.Flags().StringVar(&opts.configPath, "config", config.DefaultConfigPath, "path to Adarga config.json")
	cmd.Flags().BoolVar(&opts.shareBans, "share-bans", true, "share locally confirmed bans with the Fleet Hub")
	cmd.Flags().IntVar(&opts.intervalS, "interval", defaultJoinIntervalS, "heartbeat sync interval in seconds")
	cmd.Flags().BoolVar(&opts.noRestart, "no-restart", false, "skip restarting adarga.service after updating config")
	cmd.Flags().BoolVar(&opts.leave, "leave", false, "detach this VPS from the Fleet Hub by clearing fleet config")
	return cmd
}

func runJoin(ctx context.Context, out io.Writer, opts joinOptions) error {
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}

	if opts.leave {
		cfg.Fleet = config.FleetConfig{}
		if writeErr := writeConfigAtomic(opts.configPath, cfg); writeErr != nil {
			return writeErr
		}
		if _, pErr := fmt.Fprintf(out, "detached from Fleet Hub (updated %s)\n", opts.configPath); pErr != nil {
			return pErr
		}
		return maybeRestartAgent(ctx, out, opts.noRestart)
	}

	fleetCfg, err := resolveJoinFleetConfig(opts)
	if err != nil {
		return err
	}
	cfg.Fleet = fleetCfg

	if writeErr := writeConfigAtomic(opts.configPath, cfg); writeErr != nil {
		return writeErr
	}
	groupSuffix := ""
	if fleetCfg.Group != "" {
		groupSuffix = fmt.Sprintf(" [group: %s]", fleetCfg.Group)
	}
	if _, pErr := fmt.Fprintf(out, "joined Fleet Hub %s as node %q%s (config: %s, mode 0600)\n", fleetCfg.HubURL, fleetCfg.NodeName, groupSuffix, opts.configPath); pErr != nil {
		return pErr
	}
	return maybeRestartAgent(ctx, out, opts.noRestart)
}

func resolveJoinFleetConfig(opts joinOptions) (config.FleetConfig, error) {
	hubURL, err := validateHubURL(opts.hubURL)
	if err != nil {
		return config.FleetConfig{}, err
	}
	token := strings.TrimSpace(opts.token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("ADARGA_FLEET_TOKEN"))
	}
	if token == "" {
		return config.FleetConfig{}, errors.New("missing fleet auth token: pass --token or set ADARGA_FLEET_TOKEN")
	}

	nodeName := strings.TrimSpace(opts.nodeName)
	if nodeName == "" {
		if host, hErr := os.Hostname(); hErr == nil {
			nodeName = strings.TrimSpace(host)
		}
	}
	intervalS := opts.intervalS
	if intervalS <= 0 {
		intervalS = defaultJoinIntervalS
	}
	group := strings.TrimSpace(opts.group)
	if group == "" {
		group = strings.TrimSpace(os.Getenv("ADARGA_FLEET_GROUP"))
	}

	return config.FleetConfig{
		HubURL:       hubURL,
		Token:        token,
		NodeName:     nodeName,
		Group:        group,
		ShareBans:    opts.shareBans,
		SyncInterval: intervalS,
	}, nil
}

func validateHubURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("missing --hub URL (e.g. --hub http://10.0.0.1:9478)")
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid --hub URL %q: must use http:// or https:// with a valid host", trimmed)
	}
	return trimmed, nil
}

func writeConfigAtomic(path string, cfg config.Config) error {
	cleanPath := filepath.Clean(path)
	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, joinDirPerm); err != nil {
		return fmt.Errorf("create config directory %q: %w", dir, err)
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmpPath := cleanPath + ".tmp"
	if writeErr := os.WriteFile(tmpPath, data, joinFilePerm); writeErr != nil {
		return fmt.Errorf("write temporary config %q: %w", tmpPath, writeErr)
	}
	if chmodErr := os.Chmod(tmpPath, joinFilePerm); chmodErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temporary config %q: %w", tmpPath, chmodErr)
	}
	if renameErr := os.Rename(tmpPath, cleanPath); renameErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace config %q: %w", cleanPath, renameErr)
	}
	return nil
}

func maybeRestartAgent(ctx context.Context, out io.Writer, noRestart bool) error {
	if noRestart {
		return nil
	}
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		_, wErr := fmt.Fprintln(out, "systemctl not found; restart adarga daemon manually to apply Fleet Hub changes")
		return wErr
	}
	cmd := exec.CommandContext(ctx, systemctl, "restart", "adarga.service")
	if outBytes, runErr := cmd.CombinedOutput(); runErr != nil {
		_, wErr := fmt.Fprintf(out, "config updated, but could not restart adarga.service (%v: %s); run 'sudo systemctl restart adarga.service'\n", runErr, strings.TrimSpace(string(outBytes)))
		return wErr
	}
	_, wErr := fmt.Fprintln(out, "restarted adarga.service; node will sync with Fleet Hub within 15s")
	return wErr
}
