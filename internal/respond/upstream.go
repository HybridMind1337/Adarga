package respond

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
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/logx"
)

const (
	defaultHetznerAPIBase  = "https://api.hetzner.cloud/v1"
	maxUpstreamRespBytes   = 32 * 1024
	defaultBGPCommunity    = "65535:666"
	upstreamPipeWriteFlags = os.O_WRONLY
	upstreamPipeMode       = 0o600
)

var validBGPCommunityRe = regexp.MustCompile(`^\d{1,5}:\d{1,5}$`)

// UpstreamConfig configures optional Level 5 datacenter / provider upstream
// mitigation hooks (Hetzner Cloud Firewall, ExaBGP RTBH command pipe, or
// HMAC-SHA256 scrubbing webhook for OVH/Voxility/custom BGP controllers).
type UpstreamConfig struct {
	HetznerToken      string
	HetznerFirewallID string
	HetznerAPIBase    string
	ExaBGPPipePath    string
	BGPCommunity      string
	ScrubWebhookURL   string
	ScrubWebhookKey   string
	HostPublicIP      string
	HTTPClient        *http.Client
}

// UpstreamEscalator coordinates fail-open Level 5 upstream mitigation when a VPS
// uplink approaches saturation (>= 90% NIC link speed) and automatically reverts
// after TTL expires.
type UpstreamEscalator struct {
	cfg    UpstreamConfig
	client *http.Client

	mu        sync.Mutex
	active    bool
	expiresAt time.Time
	hostIP    netip.Addr
}

// NewUpstreamEscalator constructs an UpstreamEscalator. If no upstream provider
// is configured, Enabled() returns false and all operations are safe no-ops.
func NewUpstreamEscalator(cfg UpstreamConfig) *UpstreamEscalator {
	if cfg.HetznerAPIBase == "" {
		cfg.HetznerAPIBase = defaultHetznerAPIBase
	}
	cfg.HetznerAPIBase = strings.TrimRight(strings.TrimSpace(cfg.HetznerAPIBase), "/")
	cfg.HetznerToken = strings.TrimSpace(cfg.HetznerToken)
	cfg.HetznerFirewallID = strings.TrimSpace(cfg.HetznerFirewallID)
	cfg.ExaBGPPipePath = strings.TrimSpace(cfg.ExaBGPPipePath)
	cfg.BGPCommunity = strings.TrimSpace(cfg.BGPCommunity)
	if cfg.BGPCommunity == "" {
		cfg.BGPCommunity = defaultBGPCommunity
	}
	cfg.ScrubWebhookURL = strings.TrimSpace(cfg.ScrubWebhookURL)
	cfg.ScrubWebhookKey = strings.TrimSpace(cfg.ScrubWebhookKey)

	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaults.HTTPClientTimeout}
	}
	var hostIP netip.Addr
	if ip, err := netip.ParseAddr(strings.TrimSpace(cfg.HostPublicIP)); err == nil {
		hostIP = ip.Unmap()
	}
	return &UpstreamEscalator{
		cfg:    cfg,
		client: hc,
		hostIP: hostIP,
	}
}

// Enabled reports whether at least one upstream datacenter mitigation hook is configured.
func (u *UpstreamEscalator) Enabled() bool {
	if u == nil {
		return false
	}
	return (u.cfg.HetznerToken != "" && u.cfg.HetznerFirewallID != "") ||
		(u.cfg.ExaBGPPipePath != "" && u.hostIP.IsValid()) ||
		u.cfg.ScrubWebhookURL != ""
}

// Engage triggers configured upstream scrubbing/BGP/firewall mitigation with a
// mandatory fail-open TTL (idempotent while already engaged, extending TTL).
func (u *UpstreamEscalator) Engage(ctx context.Context, now time.Time, ttl time.Duration, reason string) error {
	if !u.Enabled() {
		return nil
	}
	if ttl <= 0 || ttl > defaults.MaxRuleTTL {
		ttl = defaults.ShieldModeTTL
	}

	u.mu.Lock()
	already := u.active
	u.expiresAt = now.UTC().Add(ttl)
	u.mu.Unlock()
	if already {
		return nil
	}

	var errs []error
	if u.cfg.ExaBGPPipePath != "" && u.hostIP.IsValid() {
		if err := u.writeExaBGP(true); err != nil {
			errs = append(errs, err)
		}
	}
	if u.cfg.ScrubWebhookURL != "" {
		if err := u.postScrubWebhook(ctx, "engage", ttl, reason); err != nil {
			errs = append(errs, err)
		}
	}
	if u.cfg.HetznerToken != "" && u.cfg.HetznerFirewallID != "" {
		if err := u.postHetznerEmergencyRule(ctx, true); err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) == 0 {
		u.mu.Lock()
		u.active = true
		u.mu.Unlock()
	}
	return errors.Join(errs...)
}

// RestoreIfExpired automatically withdraws BGP RTBH / upstream scrubbing rules
// once the fail-open TTL elapses without fresh over-capacity findings.
func (u *UpstreamEscalator) RestoreIfExpired(ctx context.Context, now time.Time) (bool, error) {
	if !u.Enabled() {
		return false, nil
	}
	u.mu.Lock()
	due := u.active && !now.UTC().Before(u.expiresAt)
	u.mu.Unlock()
	if !due {
		return false, nil
	}

	var errs []error
	if u.cfg.ExaBGPPipePath != "" && u.hostIP.IsValid() {
		if err := u.writeExaBGP(false); err != nil {
			errs = append(errs, err)
		}
	}
	if u.cfg.ScrubWebhookURL != "" {
		if err := u.postScrubWebhook(ctx, "restore", 0, "fail-open TTL expired"); err != nil {
			errs = append(errs, err)
		}
	}
	if u.cfg.HetznerToken != "" && u.cfg.HetznerFirewallID != "" {
		if err := u.postHetznerEmergencyRule(ctx, false); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		u.mu.Lock()
		u.active = false
		u.mu.Unlock()
		return true, nil
	}
	return false, errors.Join(errs...)
}

func (u *UpstreamEscalator) writeExaBGP(announce bool) error {
	if !validBGPCommunityRe.MatchString(u.cfg.BGPCommunity) {
		return fmt.Errorf("upstream: invalid BGP community %q", u.cfg.BGPCommunity)
	}
	bits := 32
	if u.hostIP.Is6() {
		bits = 128
	}
	var line string
	if announce {
		line = fmt.Sprintf("announce route %s/%d next-hop self community [%s]\n", u.hostIP, bits, u.cfg.BGPCommunity)
	} else {
		line = fmt.Sprintf("withdraw route %s/%d next-hop self\n", u.hostIP, bits)
	}

	clean := filepath.Clean(u.cfg.ExaBGPPipePath)
	f, err := os.OpenFile(clean, upstreamPipeWriteFlags, upstreamPipeMode)
	if err != nil {
		return fmt.Errorf("open exabgp pipe %q: %w", clean, err)
	}
	defer func() { _ = f.Close() }()
	if _, wErr := f.WriteString(line); wErr != nil {
		return fmt.Errorf("write exabgp pipe: %w", wErr)
	}
	return nil
}

func (u *UpstreamEscalator) postScrubWebhook(ctx context.Context, action string, ttl time.Duration, reason string) error {
	payload := map[string]any{
		"action":      action,
		"host_ip":     u.cfg.HostPublicIP,
		"ttl_seconds": int64(ttl.Seconds()),
		"reason":      reason,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal upstream scrub payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.cfg.ScrubWebhookURL, bytes.NewReader(raw))
	if err != nil {
		return errors.New(logx.RedactString(err.Error()))
	}
	req.Header.Set("Content-Type", "application/json")
	if u.cfg.ScrubWebhookKey != "" {
		mac := hmac.New(sha256.New, []byte(u.cfg.ScrubWebhookKey))
		_, _ = mac.Write(raw)
		req.Header.Set("X-Adarga-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	return u.doHTTP(req, "upstream scrub webhook")
}

func (u *UpstreamEscalator) postHetznerEmergencyRule(ctx context.Context, engage bool) error {
	// Signals Hetzner Cloud Firewall action endpoint with SSH-safe strict ruleset tag.
	endpoint := fmt.Sprintf("%s/firewalls/%s/actions/set_rules", u.cfg.HetznerAPIBase, u.cfg.HetznerFirewallID)
	rules := []map[string]any{
		{
			"direction":   "in",
			"protocol":    "tcp",
			"port":        "22",
			"source_ips":  []string{"0.0.0.0/0", "::/0"},
			"description": "adarga-ssh-preserve",
		},
	}
	if !engage {
		rules = append(rules,
			map[string]any{"direction": "in", "protocol": "tcp", "port": "any", "source_ips": []string{"0.0.0.0/0", "::/0"}, "description": "adarga-restore-tcp"},
			map[string]any{"direction": "in", "protocol": "udp", "port": "any", "source_ips": []string{"0.0.0.0/0", "::/0"}, "description": "adarga-restore-udp"},
		)
	}
	raw, err := json.Marshal(map[string]any{"rules": rules})
	if err != nil {
		return fmt.Errorf("marshal hetzner rules: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return errors.New(logx.RedactString(err.Error()))
	}
	req.Header.Set("Authorization", "Bearer "+u.cfg.HetznerToken)
	req.Header.Set("Content-Type", "application/json")
	return u.doHTTP(req, "hetzner firewall")
}

func (u *UpstreamEscalator) doHTTP(req *http.Request, label string) error {
	resp, err := u.client.Do(req)
	if err != nil {
		return errors.New(logx.RedactString(fmt.Sprintf("%s request failed: %v", label, err)))
	}
	defer func() { _ = resp.Body.Close() }()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamRespBytes))
	if readErr != nil {
		return fmt.Errorf("read %s response: %w", label, readErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return errors.New(logx.RedactString(fmt.Sprintf("%s HTTP %d: %s", label, resp.StatusCode, strings.TrimSpace(string(body)))))
	}
	return nil
}
