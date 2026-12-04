package respond

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/logx"
)

const (
	defaultCloudflareAPIBase = "https://api.cloudflare.com/client/v4"
	cloudflareLevelAttack    = "under_attack"
	cloudflareLevelNormal    = "medium"
	maxCloudflareRespBytes   = 32 * 1024
)

// CloudflareEscalator optionally triggers Cloudflare edge protection
// (Under Attack Mode with automatic fail-open TTL and edge IP challenges)
// when an L7 flood hits a web service behind Cloudflare.
type CloudflareEscalator struct {
	apiToken string
	zoneID   string
	baseURL  string
	client   *http.Client

	mu          sync.Mutex
	underAttack bool
	expiresAt   time.Time
}

// NewCloudflareEscalator constructs an optional Cloudflare edge escalator.
// When apiToken or zoneID is empty, all methods operate safely as no-ops.
func NewCloudflareEscalator(apiToken, zoneID, baseURL string, client *http.Client) *CloudflareEscalator {
	if baseURL == "" {
		baseURL = defaultCloudflareAPIBase
	}
	if client == nil {
		client = &http.Client{Timeout: defaults.HTTPClientTimeout}
	}
	return &CloudflareEscalator{
		apiToken: strings.TrimSpace(apiToken),
		zoneID:   strings.TrimSpace(zoneID),
		baseURL:  strings.TrimRight(baseURL, "/"),
		client:   client,
	}
}

// Enabled reports whether Cloudflare API credentials are configured.
func (c *CloudflareEscalator) Enabled() bool {
	return c != nil && c.apiToken != "" && c.zoneID != ""
}

// EngageUnderAttack switches the zone's security level to "under_attack" for ttl
// (idempotent while already active, refreshing the fail-open expiry deadline).
func (c *CloudflareEscalator) EngageUnderAttack(ctx context.Context, now time.Time, ttl time.Duration) error {
	if !c.Enabled() {
		return nil
	}
	if ttl <= 0 || ttl > defaults.MaxRuleTTL {
		ttl = defaults.ShieldModeTTL
	}

	c.mu.Lock()
	alreadyActive := c.underAttack
	c.expiresAt = now.UTC().Add(ttl)
	c.mu.Unlock()

	if alreadyActive {
		return nil
	}
	if err := c.setSecurityLevel(ctx, cloudflareLevelAttack); err != nil {
		return err
	}
	c.mu.Lock()
	c.underAttack = true
	c.mu.Unlock()
	return nil
}

// RestoreIfExpired automatically reverts "under_attack" back to "medium" once the
// fail-open TTL expires without fresh L7 flood findings.
func (c *CloudflareEscalator) RestoreIfExpired(ctx context.Context, now time.Time) (bool, error) {
	if !c.Enabled() {
		return false, nil
	}
	c.mu.Lock()
	due := c.underAttack && !now.UTC().Before(c.expiresAt)
	c.mu.Unlock()
	if !due {
		return false, nil
	}
	if err := c.setSecurityLevel(ctx, cloudflareLevelNormal); err != nil {
		return false, err
	}
	c.mu.Lock()
	c.underAttack = false
	c.mu.Unlock()
	return true, nil
}

// ChallengeIP installs a Cloudflare edge managed_challenge access rule for ip.
func (c *CloudflareEscalator) ChallengeIP(ctx context.Context, ip netip.Addr, note string) error {
	if !c.Enabled() || !ip.IsValid() {
		return nil
	}
	payload := map[string]any{
		"mode": "managed_challenge",
		"configuration": map[string]string{
			"target": "ip",
			"value":  ip.String(),
		},
		"notes": note,
	}
	endpoint := fmt.Sprintf("%s/zones/%s/firewall/access_rules/rules", c.baseURL, c.zoneID)
	return c.doJSON(ctx, http.MethodPost, endpoint, payload)
}

func (c *CloudflareEscalator) setSecurityLevel(ctx context.Context, level string) error {
	endpoint := fmt.Sprintf("%s/zones/%s/settings/security_level", c.baseURL, c.zoneID)
	return c.doJSON(ctx, http.MethodPatch, endpoint, map[string]string{"value": level})
}

func (c *CloudflareEscalator) doJSON(ctx context.Context, method, endpoint string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal cloudflare payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("build cloudflare request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return errors.New(logx.RedactString(fmt.Sprintf("cloudflare request failed: %v", err)))
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxCloudflareRespBytes))
	if readErr != nil {
		body = nil
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return errors.New(logx.RedactString(fmt.Sprintf("cloudflare HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))))
	}
	return nil
}
