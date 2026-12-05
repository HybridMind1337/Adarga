package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/config"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

type doctorCheck struct {
	Name   string
	Status string // "OK", "WARN", "FAIL"
	Detail string
	Hint   string
}

func newDoctorCmd(out io.Writer) *cobra.Command {
	var cfgPath string
	var applySysctl bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Diagnose kernel, sysctl, conntrack, XDP, firewall, whitelist, and config readiness",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if applySysctl {
				if err := applyRecommendedSysctl(cmd.Context(), out); err != nil {
					return err
				}
			}

			cfg, err := config.Load(cfgPath)
			if err != nil {
				return err
			}

			agent := discovery.NewAgent(discovery.Options{
				Docker: discovery.AutoDockerClient(),
			})
			inv, err := agent.Snapshot(cmd.Context())
			if err != nil {
				return err
			}

			const coreDoctorChecks = 5
			platformChecks := platformDoctorChecks()
			checks := make([]doctorCheck, 0, len(platformChecks)+coreDoctorChecks)
			checks = append(checks,
				checkFirewallReady(inv),
				checkXDPReady(inv),
				checkWorkloadsScaled(inv),
				checkConfigPerms(cfgPath),
				checkAdminWhitelist(cmd, cfg.StorePath),
			)
			checks = append(checks, platformChecks...)

			for _, c := range checks {
				if _, wErr := fmt.Fprintf(out, "[%-4s] %-26s %s\n", c.Status, c.Name, c.Detail); wErr != nil {
					return wErr
				}
				if c.Hint != "" {
					if _, wErr := fmt.Fprintf(out, "       -> %s\n", c.Hint); wErr != nil {
						return wErr
					}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", config.DefaultConfigPath, "path to Adarga config file")
	cmd.Flags().BoolVar(&applySysctl, "apply-sysctl", false, "write /etc/sysctl.d/99-adarga.conf and apply recommended DDoS & game-server kernel sysctl tuning (Linux root)")
	return cmd
}

func checkFirewallReady(inv discovery.Inventory) doctorCheck {
	if inv.Firewall.ObserveOnly || inv.Firewall.Recommended == discovery.FirewallNone {
		return doctorCheck{
			Name:   "firewall",
			Status: "WARN",
			Detail: fmt.Sprintf("backend=%s (observe-only)", inv.Firewall.Recommended),
			Hint:   "Install nftables or iptables + ipset to enable active blocking",
		}
	}
	return doctorCheck{
		Name:   "firewall",
		Status: "OK",
		Detail: fmt.Sprintf("backend=%s (docker_chains=%t)", inv.Firewall.Recommended, inv.Firewall.DockerChainsFound),
	}
}

func checkXDPReady(inv discovery.Inventory) doctorCheck {
	if inv.System.XDP == discovery.XDPCandidate {
		return doctorCheck{
			Name:   "capture/xdp",
			Status: "OK",
			Detail: fmt.Sprintf("kernel=%s xdp=%s egress=%s", inv.System.KernelRelease, inv.System.XDP, inv.System.EgressHook),
		}
	}
	return doctorCheck{
		Name:   "capture/xdp",
		Status: "WARN",
		Detail: fmt.Sprintf("kernel=%s virt=%s (AF_PACKET fallback)", inv.System.KernelRelease, inv.System.Virtualization),
		Hint:   "Use Linux kernel >= 5.8 on KVM/bare-metal for line-rate XDP mitigation",
	}
}

func checkWorkloadsScaled(inv discovery.Inventory) doctorCheck {
	prof := discovery.SummarizeWorkloads(inv)
	if prof.TotalGameServers == 0 {
		return doctorCheck{
			Name:   "workloads/auto-scale",
			Status: "OK",
			Detail: fmt.Sprintf("0 game servers (volumetric_floor=%.0f pps, egress_floor=%.0f pps)", prof.VolumetricFloorPPS, prof.EgressFloorPPS),
		}
	}
	return doctorCheck{
		Name:   "workloads/auto-scale",
		Status: "OK",
		Detail: fmt.Sprintf("%d game server(s) detected (auto-scaled floors: ingress=%.0f pps, egress=%.0f pps, protected_ports=%d)",
			prof.TotalGameServers, prof.VolumetricFloorPPS, prof.EgressFloorPPS, len(prof.ProtectedGamePorts())),
	}
}

func checkConfigPerms(path string) doctorCheck {
	info, err := os.Stat(path)
	if err != nil {
		return doctorCheck{
			Name:   "config",
			Status: "WARN",
			Detail: fmt.Sprintf("%s not found (running zero-config defaults)", path),
			Hint:   "Create /etc/adarga/config.json (chmod 0600) with Discord webhook URLs",
		}
	}
	mode := info.Mode().Perm()
	if mode&0o077 != 0 {
		return doctorCheck{
			Name:   "config",
			Status: "WARN",
			Detail: fmt.Sprintf("%s mode=%04o (world/group readable)", path, mode),
			Hint:   fmt.Sprintf("Run: chmod 0600 %s", path),
		}
	}
	return doctorCheck{Name: "config", Status: "OK", Detail: fmt.Sprintf("%s mode=%04o", path, mode)}
}

func checkAdminWhitelist(cmd *cobra.Command, dbPath string) doctorCheck {
	st, err := store.Open(cmd.Context(), dbPath, store.Options{ReadOnly: true})
	if err != nil {
		return doctorCheck{
			Name:   "admin_whitelist",
			Status: "WARN",
			Detail: fmt.Sprintf("cannot inspect %s (%v)", dbPath, err),
			Hint:   "Run 'sudo adarga install' over SSH or check 'sudo adarga whitelist list'",
		}
	}
	defer func() { _ = st.Close() }()

	wl, err := whitelist.New(cmd.Context(), st, nil)
	if err != nil {
		return doctorCheck{Name: "admin_whitelist", Status: "WARN", Detail: err.Error()}
	}
	status := wl.CheckStartupAdmin()
	if !status.HasAdminEntry {
		return doctorCheck{
			Name:   "admin_whitelist",
			Status: "WARN",
			Detail: "no persisted admin_session entry (daemon will start in observe-only mode)",
			Hint:   "Run 'sudo adarga install' over SSH or 'sudo adarga whitelist add <your-ip>/32'",
		}
	}
	return doctorCheck{
		Name:   "admin_whitelist",
		Status: "OK",
		Detail: fmt.Sprintf("%d persisted admin session(s)", status.AdminCount),
	}
}
