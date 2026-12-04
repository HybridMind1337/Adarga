package cli

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/notify/discord"
)

type notifyTestRequest struct {
	Channel string `json:"channel"`
}

type notifyTestResponse struct {
	Results map[string]string `json:"results"`
}

func newNotifyCmd(getClient func() *SocketClient, out io.Writer) *cobra.Command {
	notifyCmd := &cobra.Command{
		Use:   "notify",
		Short: "Test and manage notification channels",
	}

	var (
		channel    string
		webhookURL string
	)

	testCmd := &cobra.Command{
		Use:   "test",
		Short: "Send a test notification to configured Discord channels (or a direct --webhook URL)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if webhookURL != "" {
				return runDirectWebhookTest(cmd, out, channel, webhookURL)
			}
			req := notifyTestRequest{Channel: channel}
			var resp notifyTestResponse
			if err := getClient().doJSON(cmd.Context(), http.MethodPost, "/v1/notify/test", req, &resp); err != nil {
				return err
			}
			if len(resp.Results) == 0 {
				_, err := fmt.Fprintf(out, "Notification test sent (%s)\n", channel)
				return err
			}
			for _, ch := range slices.Sorted(maps.Keys(resp.Results)) {
				if _, err := fmt.Fprintf(out, "channel %-8s : %s\n", ch, resp.Results[ch]); err != nil {
					return err
				}
			}
			return nil
		},
	}
	testCmd.Flags().StringVar(&channel, "channel", "all", "channel to test: all, critical, warning, or info")
	testCmd.Flags().StringVar(&webhookURL, "webhook", "", "optional Discord webhook URL to test directly without contacting the daemon")

	notifyCmd.AddCommand(testCmd)
	return notifyCmd
}

func runDirectWebhookTest(cmd *cobra.Command, out io.Writer, rawChannel, webhookURL string) error {
	ch := notify.ChannelInfo
	if rawChannel != "" && rawChannel != "all" {
		parsed, err := notify.ParseChannel(rawChannel)
		if err != nil {
			return err
		}
		ch = parsed
	}
	cfg := discord.Config{}
	switch ch {
	case notify.ChannelCritical:
		cfg.CriticalURL = webhookURL
	case notify.ChannelWarning:
		cfg.WarningURL = webhookURL
	default:
		cfg.InfoURL = webhookURL
	}
	n := discord.New(cfg)
	if err := n.Test(cmd.Context(), ch); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "Direct Discord test succeeded on channel %s\n", ch)
	return err
}
