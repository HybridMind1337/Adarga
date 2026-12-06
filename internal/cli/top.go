package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/api"
	"github.com/hybridmind1337/adarga/internal/respond"
)

const (
	topDefaultInterval  = 1 * time.Second
	topMaxBansShown     = 10
	topProgressBarWidth = 24
	topBitsPerByte      = 8.0
	topBitsPerMbps      = 1_000_000.0
	topPercentScale     = 100.0
	topRuleWidth        = 86
	topReasonMaxLen     = 44
	topEllipsisLen      = 3
)

func newTopCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	var interval time.Duration
	var once bool

	cmd := &cobra.Command{
		Use:   "top",
		Short: "Live terminal dashboard showing real-time throughput, self-learning, XDP filters, and active bans",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if interval <= 0 {
				interval = topDefaultInterval
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			client := getClient()
			if err := renderTopFrame(ctx, client, out, !once); err != nil {
				return err
			}
			if once {
				return nil
			}

			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-ticker.C:
					if err := renderTopFrame(ctx, client, out, true); err != nil {
						return err
					}
				}
			}
		},
	}

	cmd.Flags().DurationVar(&interval, "interval", topDefaultInterval, "refresh interval (e.g. 1s, 2s)")
	cmd.Flags().BoolVar(&once, "once", false, "render a single frame without clearing screen and exit")
	return cmd
}

func renderTopFrame(ctx context.Context, client *SocketClient, out io.Writer, clearScreen bool) error {
	var st api.StatusSnapshot
	if err := client.doJSON(ctx, http.MethodGet, "/v1/status", nil, &st); err != nil {
		return err
	}
	var bans []respond.BanRecord
	if bansErr := client.doJSON(ctx, http.MethodGet, "/v1/bans", nil, &bans); bansErr != nil {
		bans = nil
	}

	var b strings.Builder
	if clearScreen {
		b.WriteString("\033[H\033[2J")
	}

	mode := "ACTIVE"
	if st.ProtectionDisabled {
		mode = "PANIC (DISABLED)"
	} else if st.ObserveOnly {
		mode = "OBSERVE-ONLY"
	}

	mbps := (st.IngressBPS * topBitsPerByte) / topBitsPerMbps
	fmt.Fprintf(&b, "ADARGA LIVE MONITOR (%s)  |  Mode: %s  |  Uptime: %s  |  Ctrl+C to quit\n",
		st.Version, mode, st.Uptime.Round(time.Second))
	b.WriteString(strings.Repeat("=", topRuleWidth) + "\n")
	fmt.Fprintf(&b, "Datapath   : capture=%-16s egress=%-12s firewall=%s\n",
		st.CaptureMode, st.EgressMode, st.FirewallBackend)
	fmt.Fprintf(&b, "Throughput : ingress=%-10.0f pps (%.2f Mbps)   egress=%.0f pps   dropped=%.0f pps\n",
		st.IngressPPS, mbps, st.EgressPPS, st.DroppedPPS)
	fmt.Fprintf(&b, "Conntrack  : [%s] %.1f%%   XDP Filters: %d   Active Bans: %d\n",
		renderBar(st.ConntrackUtilization, topProgressBarWidth),
		st.ConntrackUtilization*topPercentScale, st.ActiveXDPFilters, st.ActiveBans)
	b.WriteString(strings.Repeat("-", topRuleWidth) + "\n")
	fmt.Fprintf(&b, "Self-Learn : Baseline Maturity %d%%  |  Player Shield: %d  |  Regulars: %d  |  Peers: %d  |  Auto-Tuned: %d\n",
		st.BaselineReadinessPct, st.ProtectedPlayers, st.TrustedRegulars, st.OutboundPeers, st.AutoTuneAdjustments)
	if len(st.WarmupPorts) > 0 {
		fmt.Fprintf(&b, "Shadow Warm: ports=%v\n", st.WarmupPorts)
	}
	b.WriteString(strings.Repeat("-", topRuleWidth) + "\n")
	fmt.Fprintf(&b, "Active Kernel Bans (showing up to %d of %d):\n", min(len(bans), topMaxBansShown), len(bans))
	if len(bans) == 0 {
		b.WriteString("  (none - all traffic clean)\n")
	} else {
		now := time.Now().UTC()
		for i := 0; i < len(bans) && i < topMaxBansShown; i++ {
			rec := &bans[i]
			rem := max(rec.ExpiresAt.Sub(now).Round(time.Second), 0)
			fmt.Fprintf(&b, "  %-20s %-8s ttl=%-8s %s\n",
				rec.Rule.Prefix.String(), rec.Rule.Direction.String(), rem, truncateTop(rec.Rule.Reason, topReasonMaxLen))
		}
	}

	_, err := io.WriteString(out, b.String())
	return err
}

func renderBar(ratio float64, width int) string {
	clamped := min(max(ratio, 0), 1)
	filled := int(clamped * float64(width))
	return strings.Repeat("#", filled) + strings.Repeat(".", width-filled)
}

func truncateTop(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-topEllipsisLen] + "..."
}
