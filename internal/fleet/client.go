package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/api"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/kit/logx"
	"github.com/hybridmind1337/adarga/internal/respond"
)

const maxClientRespBytes = 1024 * 1024

// ClientOptions configures the agent-side Fleet Hub synchronization worker.
type ClientOptions struct {
	HubURL           string
	Token            string
	NodeName         string
	Group            string
	HostIP           string
	Version          string
	ShareBans        bool
	SyncInterval     time.Duration
	StatusFn         func(context.Context) api.StatusSnapshot
	MetricsFn        func() api.MetricsSnapshot
	ServicesFn       func() []NodeService
	WorkloadFn       func() *NodeWorkload
	IncidentsFn      func() []SharedIncident
	ApplyWhitelistFn func(context.Context, []WhitelistEntry) error
	ApplyGeoShieldFn func(*respond.GeoShieldPolicy)
	UploadPCAPFn     func(context.Context) (filename string, data []byte, err error)
	NotifyTestFn     func(context.Context) error
	UpdateFn         func(context.Context) (string, error)
	SetObserveFn     func(bool)
	Coordinator      respond.Coordinator
	Clock            clock.Clock
	Logger           *slog.Logger
	HTTPClient       *http.Client
}

// Client pushes live node telemetry, discovered services, recent incidents, and
// locally confirmed bans to the Fleet Hub, and applies peer-reported bans,
// fleet whitelist entries, and remote commands safely through local guards.
type Client struct {
	hubURL           string
	token            string
	nodeName         string
	group            string
	hostIP           string
	version          string
	shareBans        bool
	syncInterval     time.Duration
	statusFn         func(context.Context) api.StatusSnapshot
	metricsFn        func() api.MetricsSnapshot
	servicesFn       func() []NodeService
	workloadFn       func() *NodeWorkload
	incidentsFn      func() []SharedIncident
	applyWhitelistFn func(context.Context, []WhitelistEntry) error
	applyGeoShieldFn func(*respond.GeoShieldPolicy)
	uploadPCAPFn     func(context.Context) (string, []byte, error)
	notifyTestFn     func(context.Context) error
	updateFn         func(context.Context) (string, error)
	setObserveFn     func(bool)
	coord            respond.Coordinator
	clk              clock.Clock
	log              *slog.Logger
	httpClient       *http.Client

	mu      sync.Mutex
	applied map[netip.Prefix]time.Time
}

// NewClient constructs a Fleet sync client. Returns nil if HubURL or Token is empty.
func NewClient(opts ClientOptions) *Client {
	hubURL := strings.TrimRight(strings.TrimSpace(opts.HubURL), "/")
	token := strings.TrimSpace(opts.Token)
	if hubURL == "" || token == "" {
		return nil
	}
	interval := opts.SyncInterval
	if interval <= 0 {
		interval = DefaultSyncInterval
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.NewReal()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaults.HTTPClientTimeout}
	}
	return &Client{
		hubURL:           hubURL,
		token:            token,
		nodeName:         opts.NodeName,
		group:            strings.TrimSpace(opts.Group),
		hostIP:           opts.HostIP,
		version:          opts.Version,
		shareBans:        opts.ShareBans,
		syncInterval:     interval,
		statusFn:         opts.StatusFn,
		metricsFn:        opts.MetricsFn,
		servicesFn:       opts.ServicesFn,
		workloadFn:       opts.WorkloadFn,
		incidentsFn:      opts.IncidentsFn,
		applyWhitelistFn: opts.ApplyWhitelistFn,
		applyGeoShieldFn: opts.ApplyGeoShieldFn,
		uploadPCAPFn:     opts.UploadPCAPFn,
		notifyTestFn:     opts.NotifyTestFn,
		updateFn:         opts.UpdateFn,
		setObserveFn:     opts.SetObserveFn,
		coord:            opts.Coordinator,
		clk:              clk,
		log:              logger,
		httpClient:       httpClient,
		applied:          make(map[netip.Prefix]time.Time),
	}
}

// Run executes periodic Fleet Hub sync ticks until ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if err := c.SyncOnce(ctx); err != nil {
		c.log.WarnContext(ctx, "initial fleet sync failed", "error", err)
	}
	ticker := time.NewTicker(c.syncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := c.SyncOnce(ctx); err != nil {
				c.log.WarnContext(ctx, "fleet sync failed", "error", err)
			}
		}
	}
}

// SyncOnce performs one heartbeat, incident, whitelist, and shared-ban exchange.
func (c *Client) SyncOnce(ctx context.Context) error {
	now := c.clk.Now().UTC()
	reqPayload := c.buildSyncRequest(ctx, now)

	raw, err := json.Marshal(reqPayload)
	if err != nil {
		return fmt.Errorf("marshal fleet sync: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.hubURL+"/api/v1/sync", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("build fleet sync request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.token)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return errors.New(logx.RedactString(fmt.Sprintf("fleet hub request failed: %v", err)))
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxClientRespBytes))
	if readErr != nil {
		return fmt.Errorf("read fleet sync response: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New(logx.RedactString(fmt.Sprintf("fleet hub HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))))
	}

	var syncResp SyncResponse
	if unmarshalErr := json.Unmarshal(body, &syncResp); unmarshalErr != nil {
		return fmt.Errorf("decode fleet sync response: %w", unmarshalErr)
	}

	if c.applyWhitelistFn != nil && len(syncResp.Whitelist) > 0 {
		if wlErr := c.applyWhitelistFn(ctx, syncResp.Whitelist); wlErr != nil {
			c.log.WarnContext(ctx, "failed to sync fleet whitelist locally", "error", wlErr)
		}
	}
	if c.applyGeoShieldFn != nil {
		c.applyGeoShieldFn(syncResp.GeoShield)
	}
	c.applyCommand(ctx, syncResp.Command)
	c.applySharedBans(ctx, syncResp.Bans, now)
	return nil
}

func (c *Client) buildSyncRequest(ctx context.Context, now time.Time) SyncRequest {
	hb := NodeHeartbeat{
		Name:     c.nodeName,
		Group:    c.group,
		HostIP:   c.hostIP,
		Version:  c.version,
		LastSeen: now,
		Online:   true,
	}
	if c.statusFn != nil {
		st := c.statusFn(ctx)
		hb.FirewallBackend = st.FirewallBackend
		hb.CaptureMode = st.CaptureMode
		hb.EgressMode = st.EgressMode
		hb.ObserveOnly = st.ObserveOnly
		hb.ProtectionDisabled = st.ProtectionDisabled
		hb.ActiveBans = st.ActiveBans
		hb.UptimeSeconds = int64(st.Uptime.Seconds())
	}
	if c.metricsFn != nil {
		m := c.metricsFn()
		hb.IngressPPS = m.IngressPPS
		hb.IngressBPS = m.IngressBPS
		hb.EgressPPS = m.EgressPPS
		hb.DroppedPPS = m.DroppedPPS
		hb.ActiveXDPFilters = m.ActiveXDPFilters
		hb.ConntrackUtilization = m.ConntrackUtilization
	}
	if c.servicesFn != nil {
		hb.Services = c.servicesFn()
	}
	if c.workloadFn != nil {
		hb.Workload = c.workloadFn()
	}

	var localBans []SharedBan
	if c.shareBans && c.coord != nil {
		if recs, err := c.coord.ListBans(ctx); err == nil {
			for i := range recs {
				rec := &recs[i]
				if !rec.ExpiresAt.After(now) || strings.HasPrefix(rec.Rule.Reason, FleetReasonPrefix) {
					continue
				}
				localBans = append(localBans, SharedBan{
					Prefix:     rec.Rule.Prefix,
					Direction:  rec.Rule.Direction,
					Reason:     rec.Rule.Reason,
					SourceNode: c.nodeName,
					CreatedAt:  now,
					ExpiresAt:  rec.ExpiresAt,
				})
			}
		}
	}

	var incidents []SharedIncident
	if c.incidentsFn != nil {
		incidents = c.incidentsFn()
	}
	return SyncRequest{Node: hb, LocalBans: localBans, RecentIncidents: incidents}
}

func (c *Client) applyCommand(ctx context.Context, cmd *NodeCommand) {
	if cmd == nil {
		return
	}
	switch cmd.Action {
	case "panic":
		if c.coord != nil {
			if err := c.coord.Panic(ctx); err != nil {
				c.log.WarnContext(ctx, "fleet panic command failed", "error", err)
			}
		}
	case "resume":
		if c.coord != nil {
			if err := c.coord.Resume(ctx); err != nil {
				c.log.WarnContext(ctx, "fleet resume command failed", "error", err)
			}
		}
	case "notify_test":
		if c.notifyTestFn != nil {
			if err := c.notifyTestFn(ctx); err != nil {
				c.log.WarnContext(ctx, "fleet notify_test command failed", "error", err)
			}
		}
	case "update":
		if c.updateFn != nil {
			if msg, err := c.updateFn(ctx); err != nil {
				c.log.WarnContext(ctx, "fleet update command failed", "error", err)
			} else {
				c.log.InfoContext(ctx, "fleet update command result", "status", msg)
			}
		}
	case "observe_on":
		if c.setObserveFn != nil {
			c.setObserveFn(true)
			c.log.InfoContext(ctx, "fleet command switched node into observe-only mode")
		}
	case "observe_off":
		if c.setObserveFn != nil {
			c.setObserveFn(false)
			c.log.InfoContext(ctx, "fleet command switched node into active protection mode")
		}
	case "upload_pcap":
		if c.uploadPCAPFn != nil {
			fname, raw, err := c.uploadPCAPFn(ctx)
			if err != nil {
				c.log.WarnContext(ctx, "fleet upload_pcap command failed", "error", err)
			} else if len(raw) > 0 {
				if upErr := c.UploadPCAP(ctx, fname, raw); upErr != nil {
					c.log.WarnContext(ctx, "failed to upload pcap to fleet hub", "file", fname, "error", upErr)
				}
			}
		}
	}
}

// UploadPCAP sends a bounded forensic PCAP snapshot (<= MaxHubPCAPBytes) to the Hub.
func (c *Client) UploadPCAP(ctx context.Context, filename string, data []byte) error {
	if c == nil || len(data) == 0 || len(data) > MaxHubPCAPBytes {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.hubURL+"/api/v1/pcaps/upload", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("build pcap upload request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("X-Adarga-Node", c.nodeName)
	req.Header.Set("X-Adarga-Filename", filename)
	req.Header.Set("Content-Type", "application/vnd.tcpdump.pcap")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return errors.New(logx.RedactString(fmt.Sprintf("pcap upload failed: %v", err)))
	}
	defer func() { _ = resp.Body.Close() }()
	if _, cpErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxClientRespBytes)); cpErr != nil {
		return fmt.Errorf("drain pcap upload response: %w", cpErr)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("pcap upload HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) applySharedBans(ctx context.Context, bans []SharedBan, now time.Time) {
	if c.coord == nil || c.coord.IsDisabled() {
		return
	}
	c.mu.Lock()
	for pfx, exp := range c.applied {
		if !exp.After(now) {
			delete(c.applied, pfx)
		}
	}
	c.mu.Unlock()

	for i := range bans {
		ban := &bans[i]
		if ban.SourceNode == c.nodeName || !ban.Prefix.IsValid() || !ban.ExpiresAt.After(now) {
			continue
		}
		c.mu.Lock()
		prevExp, seen := c.applied[ban.Prefix]
		c.mu.Unlock()
		if seen && !ban.ExpiresAt.After(prevExp) {
			continue
		}

		ttl := min(ban.ExpiresAt.Sub(now), defaults.MaxRuleTTL)
		reason := fmt.Sprintf("%s%s: %s", FleetReasonPrefix, ban.SourceNode, ban.Reason)
		if err := c.coord.ManualBan(ctx, ban.Prefix, ban.Direction, ttl, reason); err != nil {
			c.log.DebugContext(ctx, "skipped fleet shared ban (local guard/whitelist)", "prefix", ban.Prefix, "error", err)
			continue
		}
		c.mu.Lock()
		c.applied[ban.Prefix] = ban.ExpiresAt
		c.mu.Unlock()
	}
}
