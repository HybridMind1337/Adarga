package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/config"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

func newInstallCmd(out io.Writer) *cobra.Command {
	var (
		cfgPath    string
		allowNoSSH bool
	)
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Initialize Adarga state, verify active admin SSH session, and persist initial whitelist",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			agent := discovery.NewAgent(discovery.Options{
				Docker: discovery.AutoDockerClient(),
			})
			inv, err := agent.Snapshot(cmd.Context())
			if err != nil {
				return fmt.Errorf("discovery failed during install: %w", err)
			}

			st, err := store.Open(cmd.Context(), cfg.StorePath, store.Options{})
			if err != nil {
				return fmt.Errorf("open store during install: %w", err)
			}
			defer func() { _ = st.Close() }()

			wl, err := whitelist.New(cmd.Context(), st, nil)
			if err != nil {
				return err
			}
			if seedErr := wl.SeedFromInventory(cmd.Context(), inv); seedErr != nil {
				return seedErr
			}
			if !allowNoSSH {
				if valErr := wl.ValidateInstall(); valErr != nil {
					return fmt.Errorf("%w (connect over SSH or pass --allow-no-admin to install in observe-only mode)", valErr)
				}
			}

			_, err = fmt.Fprintf(out, "Adarga initialized: firewall=%s active_admins=%d suggested_admins=%d services=%d\n",
				inv.Firewall.Recommended, len(inv.ActiveAdminIPs), len(inv.SuggestedAdminIPs), len(inv.Services))
			return err
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", config.DefaultConfigPath, "path to Adarga config file")
	cmd.Flags().BoolVar(&allowNoSSH, "allow-no-admin", false, "permit install without an active SSH admin session (daemon will start in observe-only mode)")
	return cmd
}

func newUninstallCmd(out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Flush all Adarga-owned firewall rules cleanly without touching foreign Docker/UFW rules",
		RunE: func(cmd *cobra.Command, _ []string) error {
			flushed, err := flushBackendsDirectly(cmd.Context())
			if err != nil {
				return fmt.Errorf("flush Adarga firewall rules: %w", err)
			}
			_, err = fmt.Fprintf(out, "uninstall cleanup complete: flushed %d Adarga-owned firewall backend(s)\n", flushed)
			return err
		},
	}
}
