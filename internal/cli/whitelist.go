package cli

import (
	"fmt"
	"io"
	"net/http"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

type whitelistReq struct {
	Prefix string `json:"prefix"`
	Reason string `json:"reason,omitempty"`
}

func newWhitelistCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "whitelist",
		Short: "Inspect or modify protected whitelist entries",
	}

	cmd.AddCommand(
		newWhitelistListCmd(getClient, out),
		newWhitelistAddCmd(getClient, out),
		newWhitelistRemoveCmd(getClient, out),
	)
	return cmd
}

func newWhitelistListCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all system-protected and operator whitelist entries",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var entries []whitelist.Entry
			if err := getClient().doJSON(cmd.Context(), http.MethodGet, "/v1/whitelist", nil, &entries); err != nil {
				return err
			}
			if len(entries) == 0 {
				_, err := fmt.Fprintln(out, "whitelist is empty")
				return err
			}
			for _, e := range entries {
				if _, err := fmt.Fprintf(out, "%s\t%s\tprotected=%t\t%s\n",
					e.Prefix, e.Source, e.Protected, e.Reason); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func newWhitelistAddCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	var reason string
	cmd := newWhitelistMutateCmd(
		"add <ip-or-cidr>",
		"Add an IP or CIDR to the whitelist",
		http.MethodPost,
		"whitelisted %s\n",
		func(pfx string) any { return whitelistReq{Prefix: pfx, Reason: reason} },
		getClient,
		out,
	)
	cmd.Flags().StringVar(&reason, "reason", "operator whitelist entry", "reason for whitelisting")
	return cmd
}

type whitelistRemoveReq struct {
	Prefix       string `json:"prefix"`
	ConfirmAdmin bool   `json:"confirm_admin,omitempty"`
}

func newWhitelistRemoveCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	var confirmAdmin bool
	cmd := newWhitelistMutateCmd(
		"remove <ip-or-cidr>",
		"Remove an operator whitelist entry (or a stale admin entry with --confirm-admin)",
		http.MethodDelete,
		"removed %s from whitelist\n",
		func(pfx string) any { return whitelistRemoveReq{Prefix: pfx, ConfirmAdmin: confirmAdmin} },
		getClient,
		out,
	)
	cmd.Flags().BoolVar(&confirmAdmin, "confirm-admin", false, "explicitly confirm removal of a stale admin_session entry (last admin can never be removed)")
	return cmd
}

func newWhitelistMutateCmd(
	use, short, method, successFmt string,
	buildReq func(prefix string) any,
	getClient func() *SocketClient,
	out io.Writer,
) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pfx, err := netx.ParsePrefixOrAddr(args[0])
			if err != nil {
				return err
			}
			if doErr := getClient().doJSON(cmd.Context(), method, "/v1/whitelist", buildReq(pfx.String()), nil); doErr != nil {
				return doErr
			}
			_, err = fmt.Fprintf(out, successFmt, pfx)
			return err
		},
	}
}
