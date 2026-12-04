// Package discord implements Adarga's multi-channel Discord webhook notifier
// with rich ordered embeds, HTTP 429 Retry-After compliance, exponential backoff,
// and automatic secret redaction on all errors.
package discord

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/kit/logx"
	"github.com/hybridmind1337/adarga/internal/kit/retry"
	"github.com/hybridmind1337/adarga/internal/notify"
)

const (
	defaultUsername     = "Adarga"
	maxResponseBodyRead = 64 * 1024
)

// ErrNoWebhookConfigured is returned by Test when no webhook URL is set for the channel.
var ErrNoWebhookConfigured = errors.New("discord: no webhook URL configured for channel")

// Config holds per-channel Discord webhook URLs and HTTP delivery tuning.
type Config struct {
	CriticalURL     string
	WarningURL      string
	InfoURL         string
	Username        string
	Hostname        string
	Version         string
	UseLegacyEmbeds bool
	HTTPClient      *http.Client
	RetryPolicy     retry.Policy
	Clock           clock.Clock
}

// Notifier delivers notify.Events as Discord webhook rich embeds.
type Notifier struct {
	cfg    Config
	client *http.Client
	policy retry.Policy
	clk    clock.Clock
}

// New constructs a Discord webhook Notifier.
func New(cfg Config) *Notifier {
	if cfg.Username == "" {
		cfg.Username = defaultUsername
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaults.HTTPClientTimeout}
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.NewReal()
	}
	policy := cfg.RetryPolicy
	if policy.Clock == nil {
		policy.Clock = clk
	}
	return &Notifier{
		cfg:    cfg,
		client: client,
		policy: policy,
		clk:    clk,
	}
}

// Name returns the canonical notifier identifier.
func (n *Notifier) Name() string { return "discord" }

// Send serializes event as a Discord Components V2 card (or legacy embed when
// UseLegacyEmbeds is enabled) and posts it to the channel's webhook, honoring
// HTTP 429 Retry-After and exponential backoff.
func (n *Notifier) Send(ctx context.Context, event notify.Event) error {
	targetURL := n.urlForChannel(event.Channel)
	if targetURL == "" {
		return nil
	}
	return n.deliver(ctx, targetURL, event)
}

// Test sends a live verification card to the webhook configured for channel.
func (n *Notifier) Test(ctx context.Context, channel notify.Channel) error {
	targetURL := n.exactURLForChannel(channel)
	if targetURL == "" {
		return fmt.Errorf("%w: %s", ErrNoWebhookConfigured, channel)
	}
	now := n.clk.Now().UTC()
	host := strings.TrimSpace(n.cfg.Hostname)
	if host == "" {
		host = "adarga-host"
	}
	renderer := "Components V2"
	if n.cfg.UseLegacyEmbeds {
		renderer = "Legacy Embed"
	}
	ev := notify.Event{
		ID:       fmt.Sprintf("test:%s:%d", channel, now.UnixNano()),
		Channel:  channel,
		Kind:     notify.EventStartup,
		Title:    fmt.Sprintf("Webhook Delivery Verified (%s)", channel),
		Summary:  "Test alert triggered via `adarga notify test`. Channel routing and formatting are operational.",
		Hostname: host,
		Fields: []notify.Field{
			{Name: "Host", Value: host, Inline: true},
			{Name: "Channel", Value: channel.String(), Inline: true},
			{Name: "Status", Value: "Operational", Inline: true},
			{Name: "Renderer", Value: renderer, Inline: true},
		},
		OccurredAt: now,
	}
	return n.deliver(ctx, targetURL, ev)
}

func (n *Notifier) deliver(ctx context.Context, targetURL string, event notify.Event) error {
	var (
		raw []byte
		err error
	)
	if n.cfg.UseLegacyEmbeds {
		raw, err = json.Marshal(n.buildPayload(event))
	} else {
		targetURL = withComponentsQuery(targetURL)
		raw, err = json.Marshal(n.buildComponentsV2Payload(event))
	}
	if err != nil {
		return fmt.Errorf("marshal discord payload: %w", err)
	}
	return n.postWithRetry(ctx, targetURL, raw)
}

func (n *Notifier) postWithRetry(ctx context.Context, targetURL string, payload []byte) error {
	err := retry.Do(ctx, n.policy, func(attemptCtx context.Context, _ int) error {
		return n.postOnce(attemptCtx, targetURL, payload)
	})
	if err != nil {
		// Never expose webhook secrets in returned errors.
		return errors.New(logx.RedactString(err.Error()))
	}
	return nil
}

func (n *Notifier) postOnce(ctx context.Context, targetURL string, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return retry.Permanent(fmt.Errorf("build discord request: %w", err))
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("discord webhook post failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyRead))
	if readErr != nil {
		body = nil
	}

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return nil
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		wait := parseRetryAfter(resp.Header.Get("Retry-After"), body, n.clk.Now())
		return retry.WithRetryAfter(fmt.Errorf("discord rate limited (HTTP 429): %s", strings.TrimSpace(string(body))), wait)
	}

	// Permanent 4xx client errors (except 408 timeout / 429 rate limit) must not retry.
	if resp.StatusCode >= http.StatusBadRequest &&
		resp.StatusCode < http.StatusInternalServerError &&
		resp.StatusCode != http.StatusRequestTimeout {
		return retry.Permanent(fmt.Errorf("discord rejected webhook (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body))))
	}

	return fmt.Errorf("discord transient HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

func (n *Notifier) exactURLForChannel(ch notify.Channel) string {
	switch ch {
	case notify.ChannelCritical:
		return strings.TrimSpace(n.cfg.CriticalURL)
	case notify.ChannelWarning:
		return strings.TrimSpace(n.cfg.WarningURL)
	case notify.ChannelInfo:
		return strings.TrimSpace(n.cfg.InfoURL)
	default:
		return ""
	}
}

func (n *Notifier) urlForChannel(ch notify.Channel) string {
	if u := n.exactURLForChannel(ch); u != "" {
		return u
	}
	if ch == notify.ChannelInfo {
		if u := strings.TrimSpace(n.cfg.WarningURL); u != "" {
			return u
		}
	}
	return strings.TrimSpace(n.cfg.CriticalURL)
}
