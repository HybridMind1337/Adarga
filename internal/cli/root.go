package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/discovery"
)

// Build metadata injected via -ldflags at compile time.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

// RootOptions configures dependencies for CLI construction and testing.
type RootOptions struct {
	Client *SocketClient
	Out    io.Writer
	ErrOut io.Writer
}

// NewRootCmd builds the root Cobra command tree with injected dependencies.
func NewRootCmd(opts RootOptions) *cobra.Command {
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.ErrOut
	if errOut == nil {
		errOut = os.Stderr
	}

	var socketPath string
	getClient := func() *SocketClient {
		if opts.Client != nil {
			return opts.Client
		}
		return NewSocketClient(socketPath)
	}

	root := &cobra.Command{
		Use:           "adarga",
		Short:         "Adarga autonomous DDoS and abuse protection agent for Linux VPS hosts",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(out)
	root.SetErr(errOut)
	root.PersistentFlags().StringVar(&socketPath, "socket", defaults.ControlSocketPath, "path to Adarga privileged Unix control socket")

	root.AddCommand(
		newVersionCmd(out),
		newRunCmd(out),
		newInstallCmd(out),
		newUninstallCmd(out),
		newDiscoverCmd(out),
		newDoctorCmd(out),
		newHubCmd(out),
		newJoinCmd(out),
		newStatusCmd(getClient, out),
		newTopCmd(getClient, out),
		newIncidentsCmd(getClient, out),
		newBanCmd(getClient, out),
		newUnbanCmd(getClient, out),
		newBansCmd(getClient, out),
		newWhitelistCmd(getClient, out),
		newPanicCmd(getClient, out),
		newResumeCmd(getClient, out),
		newNotifyCmd(getClient, out),
		newUpdateCmd(getClient, out),
	)

	return root
}

// Execute runs the CLI entrypoint using OS arguments and returns any command error.
func Execute(ctx context.Context) error {
	cmd := NewRootCmd(RootOptions{}) //nolint:contextcheck // Cobra propagates ctx to subcommands via ExecuteContext.
	return cmd.ExecuteContext(ctx)
}

func newVersionCmd(out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print Adarga version and build metadata",
		RunE: func(_ *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(out, "adarga %s (commit %s, built %s)\n", Version, Commit, BuildDate)
			return err
		},
	}
}

func newDiscoverCmd(out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "discover",
		Short: "Run zero-config environment discovery and print detected inventory",
		RunE: func(cmd *cobra.Command, _ []string) error {
			agent := discovery.NewAgent(discovery.Options{
				Docker: discovery.AutoDockerClient(),
			})
			inv, err := agent.Snapshot(cmd.Context())
			if err != nil {
				return err
			}
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(inv)
		},
	}
}
