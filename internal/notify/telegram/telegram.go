// Package telegram implements an Adarga notify.Notifier backend using the
// Telegram Bot API (sendMessage) with strict HTML escaping and secret redaction.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/logx"
	"github.com/hybridmind1337/adarga/internal/notify"
)

const (
	defaultAPIBase       = "https://api.telegram.org"
	maxTelegramTextRunes = 3900
	maxTelegramRespBytes = 64 * 1024
)

// Config configures the Telegram Bot notification backend.
type Config struct {
	BotToken   string
	ChatID     string
	Hostname   string
	APIBase    string
	HTTPClient *http.Client
}

// Client delivers Adarga alerts to a Telegram chat or supergroup topic.
type Client struct {
	botToken string
	chatID   string
	hostname string
	apiBase  string
	http     *http.Client
}

// New constructs a Telegram notifier. Returns nil if BotToken or ChatID is empty.
func New(cfg Config) *Client {
	tok := strings.TrimSpace(cfg.BotToken)
	chat := strings.TrimSpace(cfg.ChatID)
	if tok == "" || chat == "" {
		return nil
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.APIBase), "/")
	if base == "" {
		base = defaultAPIBase
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaults.HTTPClientTimeout}
	}
	return &Client{
		botToken: tok,
		chatID:   chat,
		hostname: cfg.Hostname,
		apiBase:  base,
		http:     hc,
	}
}

// Name identifies this notifier backend.
func (c *Client) Name() string { return "telegram" }

// Send formats and posts event to the configured Telegram chat.
func (c *Client) Send(ctx context.Context, event notify.Event) error {
	if c == nil {
		return nil
	}
	payload := map[string]any{
		"chat_id":                  c.chatID,
		"text":                     formatHTML(event),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal telegram payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", c.apiBase, c.botToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return errors.New(redactToken(err.Error(), c.botToken))
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New(redactToken(logx.RedactString(fmt.Sprintf("telegram send failed: %v", err)), c.botToken))
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxTelegramRespBytes))
	if readErr != nil {
		return errors.New(redactToken(fmt.Sprintf("read telegram response: %v", readErr), c.botToken))
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return errors.New(redactToken(fmt.Sprintf("telegram HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))), c.botToken))
	}
	return nil
}

// Test sends a connectivity verification message to Telegram.
func (c *Client) Test(ctx context.Context, ch notify.Channel) error {
	return c.Send(ctx, notify.Event{
		ID:         fmt.Sprintf("telegram-test-%d", time.Now().UTC().UnixNano()),
		Channel:    ch,
		Kind:       notify.EventStartup,
		Title:      "Adarga Telegram Test",
		Summary:    "Telegram Bot notification channel verified successfully.",
		Hostname:   c.hostname,
		OccurredAt: time.Now().UTC(),
	})
}

func formatHTML(ev notify.Event) string {
	var b strings.Builder
	sev := strings.ToUpper(ev.Channel.String())
	fmt.Fprintf(&b, "<b>[%s] %s</b>", html.EscapeString(sev), html.EscapeString(ev.Title))
	if ev.Hostname != "" {
		fmt.Fprintf(&b, "\n<b>Host:</b> <code>%s</code>", html.EscapeString(ev.Hostname))
	}
	if ev.Summary != "" {
		fmt.Fprintf(&b, "\n%s", html.EscapeString(ev.Summary))
	}
	for _, f := range ev.Fields {
		fmt.Fprintf(&b, "\n<b>%s:</b> %s", html.EscapeString(f.Name), html.EscapeString(f.Value))
	}
	text := b.String()
	runes := []rune(text)
	if len(runes) > maxTelegramTextRunes {
		return string(runes[:maxTelegramTextRunes]) + "..."
	}
	return text
}

func redactToken(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "[REDACTED]")
}
