package cli

import (
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
)

type banRequest struct {
	Prefix    string             `json:"prefix"`
	Direction protocol.Direction `json:"direction"`
	TTL       time.Duration      `json:"ttl"`
	Reason    string             `json:"reason"`
}

func newBanCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	var (
		ttl       time.Duration
		direction string
		reason    string
	)

	cmd := &cobra.Command{
		Use:   "ban <ip-or-cidr>",
		Short: "Temporarily ban an IP or CIDR via the running Adarga daemon",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pfx, err := netx.ParsePrefixOrAddr(args[0])
			if err != nil {
				return err
			}
			var dir protocol.Direction
			if parseErr := dir.UnmarshalText([]byte(direction)); parseErr != nil {
				return parseErr
			}
			req := banRequest{
				Prefix:    pfx.String(),
				Direction: dir,
				TTL:       ttl,
				Reason:    reason,
			}
			if doErr := getClient().doJSON(cmd.Context(), http.MethodPost, "/v1/bans", req, nil); doErr != nil {
				return doErr
			}
			_, err = fmt.Fprintf(out, "banned %s (%s, ttl=%s)\n", pfx, dir, ttl)
			return err
		},
	}

	cmd.Flags().DurationVar(&ttl, "ttl", defaults.TempBanTTL, "ban duration (must be > 0 and <= 24h)")
	cmd.Flags().StringVar(&direction, "direction", "ingress", "traffic direction: ingress or egress")
	cmd.Flags().StringVar(&reason, "reason", "manual operator ban", "audit reason recorded in decision ledger")
	return cmd
}

func newUnbanCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	return newPrefixDeleteCmd(
		"unban <ip-or-cidr>",
		"Remove an active ban via the running Adarga daemon",
		"/v1/bans",
		"unbanned %s\n",
		getClient,
		out,
	)
}

func newBansCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "bans",
		Short: "List active Adarga-owned bans",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var bans []respond.BanRecord
			if err := getClient().doJSON(cmd.Context(), http.MethodGet, "/v1/bans", nil, &bans); err != nil {
				return err
			}
			if len(bans) == 0 {
				_, err := fmt.Fprintln(out, "no active bans")
				return err
			}
			for i := range bans {
				b := &bans[i]
				if _, err := fmt.Fprintf(out, "%s\t%s\texpires=%s\treason=%s\n",
					b.Rule.Prefix, b.Rule.Direction, b.ExpiresAt.Format(time.RFC3339), b.Rule.Reason); err != nil {
					return err
				}
			}
			return nil
		},
	}
}
