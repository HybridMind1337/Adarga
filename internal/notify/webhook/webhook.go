// Package webhook implements a generic JSON webhook notify.Notifier backend
// with optional HMAC-SHA256 request signing (X-Adarga-Signature-256) for
// integrating Adarga with Slack, PagerDuty, Gotify, n8n, or custom SOC pipelines.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/logx"
	"github.com/hybridmind1337/adarga/internal/notify"
)

const maxWebhookRespBytes = 32 * 1024

// Config configures the generic JSON webhook notifier.
type Config struct {
	URL        string
	Secret     string
	Hostname   string
	HTTPClient *http.Client
}

// Client delivers structured JSON notify.Event payloads to a webhook URL.
type Client struct {
	url      string
	secret   string
	hostname string
	http     *http.Client
}

// New constructs a generic webhook notifier. Returns nil if URL is empty.
func New(cfg Config) *Client {
	u := strings.TrimSpace(cfg.URL)
	if u == "" {
		return nil
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaults.HTTPClientTimeout}
	}
	return &Client{
		url:      u,
		secret:   strings.TrimSpace(cfg.Secret),
		hostname: cfg.Hostname,
		http:     hc,
	}
}

// Name identifies this notifier backend.
func (c *Client) Name() string { return "webhook" }

// Send posts event as JSON with optional HMAC-SHA256 signature.
func (c *Client) Send(ctx context.Context, event notify.Event) error {
	if c == nil {
		return nil
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal webhook event: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(raw))
	if err != nil {
		return errors.New(logx.RedactString(fmt.Sprintf("build webhook request: %v", err)))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Adarga-Event", event.Kind.String())
	req.Header.Set("X-Adarga-Channel", event.Channel.String())
	if c.secret != "" {
		req.Header.Set("X-Adarga-Signature-256", "sha256="+SignPayload(raw, c.secret))
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New(logx.RedactString(fmt.Sprintf("webhook send failed: %v", err)))
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxWebhookRespBytes))
	if readErr != nil {
		return fmt.Errorf("read webhook response: %w", readErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return errors.New(logx.RedactString(fmt.Sprintf("webhook HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))))
	}
	return nil
}

// Test sends a connectivity verification event to the configured webhook URL.
func (c *Client) Test(ctx context.Context, ch notify.Channel) error {
	return c.Send(ctx, notify.Event{
		ID:         fmt.Sprintf("webhook-test-%d", time.Now().UTC().UnixNano()),
		Channel:    ch,
		Kind:       notify.EventStartup,
		Title:      "Adarga Webhook Test",
		Summary:    "Generic JSON webhook notification channel verified successfully.",
		Hostname:   c.hostname,
		OccurredAt: time.Now().UTC(),
	})
}

// SignPayload computes the hex-encoded HMAC-SHA256 digest of body using secret.
func SignPayload(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
