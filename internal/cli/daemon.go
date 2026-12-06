package cli

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/api"
	"github.com/hybridmind1337/adarga/internal/app"
	"github.com/hybridmind1337/adarga/internal/config"
	"github.com/hybridmind1337/adarga/internal/forensics"
	"github.com/hybridmind1337/adarga/internal/kit/logx"
)

func newRunCmd(out io.Writer) *cobra.Command {
	var (
		cfgPath     string
		observeOnly bool
		jsonLogs    bool
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the Adarga autonomous protection daemon in the foreground (used by systemd)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			if observeOnly {
				cfg.ObserveOnly = true
			}
			format := logx.FormatText
			if jsonLogs {
				format = logx.FormatJSON
			}
			logger := logx.New(logx.Options{
				Output: out,
				Level:  slog.LevelInfo,
				Format: format,
			})
			a, err := app.New(cmd.Context(), app.Options{
				Version:        Version,
				Config:         cfg,
				Logger:         logger,
				RequireRootUID: true,
			})
			if err != nil {
				return err
			}
			return a.Run(cmd.Context())
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", config.DefaultConfigPath, "path to optional Adarga JSON config file")
	cmd.Flags().BoolVar(&observeOnly, "observe-only", false, "run strictly in observe-and-alert mode without installing drop rules")
	cmd.Flags().BoolVar(&jsonLogs, "json-logs", true, "emit structured JSON logs (recommended for systemd/journald)")
	return cmd
}

func newStatusCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show live Adarga daemon status, capture mode, firewall backend, and active bans",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st api.StatusSnapshot
			if err := getClient().doJSON(cmd.Context(), http.MethodGet, "/v1/status", nil, &st); err != nil {
				return err
			}
			_, err := fmt.Fprintf(out,
				"version=%s uptime=%s firewall=%s capture=%s egress=%s observe_only=%t disabled=%t active_bans=%d active_incidents=%d\n"+
					"traffic: ingress=%.0f pps egress=%.0f pps dropped=%.0f pps xdp_filters=%d conntrack=%.1f%%\n"+
					"self_learning: readiness=%d%% player_shield=%d regulars=%d trusted_peers=%d auto_tuned=%d warmup_ports=%v\n",
				st.Version, st.Uptime.Round(time.Second), st.FirewallBackend, st.CaptureMode, st.EgressMode,
				st.ObserveOnly, st.ProtectionDisabled, st.ActiveBans, st.ActiveIncidents,
				st.IngressPPS, st.EgressPPS, st.DroppedPPS, st.ActiveXDPFilters, st.ConntrackUtilization*topPercentScale,
				st.BaselineReadinessPct, st.ProtectedPlayers, st.TrustedRegulars, st.OutboundPeers, st.AutoTuneAdjustments, st.WarmupPorts,
			)
			return err
		},
	}
}

func newIncidentsCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "incidents",
		Short: "List recent security incidents with TTD/TTM and forensic PCAP paths",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var list []forensics.Record
			if err := getClient().doJSON(cmd.Context(), http.MethodGet, "/v1/incidents", nil, &list); err != nil {
				return err
			}
			if len(list) == 0 {
				_, err := fmt.Fprintln(out, "no recorded incidents")
				return err
			}
			for i := range list {
				rec := &list[i]
				if _, err := fmt.Fprintf(out, "%s\t%s\t%s\tstate=%s\tpeak_pps=%d\tblocked=%d\tpcap=%s\n",
					rec.Incident.ID, rec.Incident.Category, rec.Incident.ServiceID,
					rec.Incident.State, rec.Incident.Stats.PeakPPS, rec.Incident.Stats.BlockedCount, rec.PCAPPath); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func newUpdateCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "update",
		Short: "Check for and apply cryptographically signed Adarga releases (minisign + SHA-256)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var resp map[string]string
			if err := getClient().doJSON(cmd.Context(), http.MethodPost, "/v1/update", nil, &resp); err != nil {
				return err
			}
			_, err := fmt.Fprintf(out, "%s\n", resp["status"])
			return err
		},
	}
}
