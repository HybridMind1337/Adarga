package fleet

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/intel"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/notify/discord"
	"github.com/hybridmind1337/adarga/internal/notify/telegram"
	"github.com/hybridmind1337/adarga/internal/notify/webhook"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/store"
)

//go:embed all:dist
var dashboardFS embed.FS

// ErrMissingToken is returned when starting a Fleet Hub without an auth token.
var ErrMissingToken = errors.New("fleet: hub auth token must not be empty")

const hubReadHeaderTimeout = 10 * time.Second

// HubOptions configures the Multi-VPS Fleet Hub server.
type HubOptions struct {
	ListenAddr        string
	Token             string
	ViewerToken       string
	OperatorTokens    map[string]string
	TenantViewers     []TenantViewer
	Version           string
	StaleAfter        time.Duration
	MonitorInterval   time.Duration
	DiscordWebhookURL string
	TelegramBotToken  string
	TelegramChatID    string
	WebhookURL        string
	WebhookSecret     string
	Notifier          notify.Notifier
	GeoIPASNPath      string
	GeoIPCountryPath  string
	Store             *store.Store
	Clock             clock.Clock
	Logger            *slog.Logger
}

// Hub coordinates heartbeats, shared TTL-bounded bans, fleet whitelist,
// incident aggregation, Dead Man's Switch alerting, remote commands,
// GeoIP/ASN emergency shield, live SSE streaming, PCAP downloads,
// and the embedded SOC Web Dashboard across multiple Adarga VPS nodes.
type Hub struct {
	listenAddr      string
	token           string
	viewerToken     string
	operators       map[string]string
	tenantViewers   []TenantViewer
	version         string
	staleAfter      time.Duration
	monitorInterval time.Duration
	st              *store.Store
	clk             clock.Clock
	log             *slog.Logger
	notifier        notify.Notifier
	asnDB           *intel.MMDBReader
	countryDB       *intel.MMDBReader
	geoShield       *respond.GeoShield
	sse             *sseBroker

	mu             sync.Mutex
	nodes          map[string]NodeHeartbeat
	bans           map[netip.Prefix]SharedBan
	whitelist      map[netip.Prefix]WhitelistEntry
	incidents      map[string]SharedIncident
	commands       map[string]NodeCommand
	offlineAlerted map[string]bool
	audit          []AuditEntry
	auditSeq       uint64
	history        []TelemetrySample
	pcaps          map[string]storedPCAP
}

// NewHub constructs a Fleet Hub instance. Token is mandatory to prevent
// unauthenticated fleet access or unauthorized ban injection.
func NewHub(ctx context.Context, opts HubOptions) (*Hub, error) {
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		return nil, ErrMissingToken
	}
	h := initBaseHub(token, opts)
	h.initHubIntegrations(ctx, opts)
	h.loadPersistedBans(ctx)
	h.loadPersistedWhitelistAndAudit(ctx)
	h.loadPersistedV26State(ctx)
	return h, nil
}

func initBaseHub(token string, opts HubOptions) *Hub {
	addr := opts.ListenAddr
	if addr == "" {
		addr = DefaultHubListenAddr
	}
	stale := opts.StaleAfter
	if stale <= 0 {
		stale = DefaultNodeStaleAfter
	}
	monInterval := opts.MonitorInterval
	if monInterval <= 0 {
		monInterval = DefaultMonitorInterval
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.NewReal()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	ops := make(map[string]string, len(opts.OperatorTokens))
	for name, tok := range opts.OperatorTokens {
		if n := sanitizeLogField(name); n != "" && strings.TrimSpace(tok) != "" {
			ops[n] = strings.TrimSpace(tok)
		}
	}

	return &Hub{
		listenAddr:      addr,
		token:           token,
		viewerToken:     strings.TrimSpace(opts.ViewerToken),
		operators:       ops,
		tenantViewers:   append([]TenantViewer(nil), opts.TenantViewers...),
		version:         opts.Version,
		staleAfter:      stale,
		monitorInterval: monInterval,
		st:              opts.Store,
		clk:             clk,
		log:             logger,
		geoShield:       respond.NewGeoShield(),
		sse:             newSSEBroker(),
		nodes:           make(map[string]NodeHeartbeat),
		bans:            make(map[netip.Prefix]SharedBan),
		whitelist:       make(map[netip.Prefix]WhitelistEntry),
		incidents:       make(map[string]SharedIncident),
		commands:        make(map[string]NodeCommand),
		offlineAlerted:  make(map[string]bool),
		pcaps:           make(map[string]storedPCAP),
	}
}

func (h *Hub) initHubIntegrations(ctx context.Context, opts HubOptions) {
	if opts.Notifier != nil {
		h.notifier = opts.Notifier
	} else {
		var sinks []notify.Notifier
		if wh := strings.TrimSpace(opts.DiscordWebhookURL); wh != "" {
			sinks = append(sinks, discord.New(discord.Config{
				CriticalURL: wh,
				WarningURL:  wh,
				InfoURL:     wh,
				Hostname:    "adarga-fleet-hub",
				Version:     h.version,
				Clock:       h.clk,
			}))
		}
		if tg := telegram.New(telegram.Config{
			BotToken: opts.TelegramBotToken,
			ChatID:   opts.TelegramChatID,
			Hostname: "adarga-fleet-hub",
		}); tg != nil {
			sinks = append(sinks, tg)
		}
		if gwh := webhook.New(webhook.Config{
			URL:      opts.WebhookURL,
			Secret:   opts.WebhookSecret,
			Hostname: "adarga-fleet-hub",
		}); gwh != nil {
			sinks = append(sinks, gwh)
		}
		if len(sinks) > 0 {
			h.notifier = notify.NewMulti(sinks...)
		}
	}
	if p := strings.TrimSpace(opts.GeoIPASNPath); p != "" {
		if db, err := intel.OpenMMDB(p); err == nil {
			h.asnDB = db
		} else {
			h.log.WarnContext(ctx, "failed to load Hub GeoIP ASN MMDB", "path", p, "error", err)
		}
	}
	if p := strings.TrimSpace(opts.GeoIPCountryPath); p != "" {
		if db, err := intel.OpenMMDB(p); err == nil {
			h.countryDB = db
		} else {
			h.log.WarnContext(ctx, "failed to load Hub GeoIP Country MMDB", "path", p, "error", err)
		}
	}
}

// Handler returns the HTTP handler mux for embedding or testing.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", h.dashboardHandler())
	mux.HandleFunc("GET /healthz", h.handleHealth)
	mux.HandleFunc("POST /api/v1/sync", h.withAdminAuth(h.handleSync))
	mux.HandleFunc("GET /api/v1/snapshot", h.withReadAuth(h.handleSnapshot))
	mux.HandleFunc("GET /api/v1/events", h.withReadAuth(h.handleEvents))
	mux.HandleFunc("POST /api/v1/bans", h.withAdminAuth(h.handleAddBan))
	mux.HandleFunc("POST /api/v1/bans/bulk", h.withAdminAuth(h.handleBulkAddBan))
	mux.HandleFunc("POST /api/v1/bans/remove", h.withAdminAuth(h.handleRemoveBan))
	mux.HandleFunc("POST /api/v1/whitelist", h.withAdminAuth(h.handleAddWhitelist))
	mux.HandleFunc("POST /api/v1/whitelist/remove", h.withAdminAuth(h.handleRemoveWhitelist))
	mux.HandleFunc("POST /api/v1/geoshield", h.withAdminAuth(h.handleSetGeoShield))
	mux.HandleFunc("POST /api/v1/geoshield/disable", h.withAdminAuth(h.handleDisableGeoShield))
	mux.HandleFunc("POST /api/v1/pcaps/upload", h.withAdminAuth(h.handleUploadPCAP))
	mux.HandleFunc("GET /api/v1/pcaps/{id}", h.withReadAuth(h.handleDownloadPCAP))
	mux.HandleFunc("POST /api/v1/nodes/all/command", h.withAdminAuth(h.handleBulkNodeCommand))
	mux.HandleFunc("POST /api/v1/nodes/{name}/command", h.withAdminAuth(h.handleNodeCommand))
	return mux
}

// ListenAndServe binds the Hub HTTP server and runs the Dead Man's Switch monitor
// until ctx is cancelled.
func (h *Hub) ListenAndServe(ctx context.Context) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", h.listenAddr)
	if err != nil {
		return fmt.Errorf("listen fleet hub %s: %w", h.listenAddr, err)
	}
	srv := &http.Server{
		Handler:           h.Handler(),
		ReadHeaderTimeout: hubReadHeaderTimeout,
		IdleTimeout:       HubIdleTimeout,
		MaxHeaderBytes:    MaxHubHeaderBytes,
	}

	go h.runHealthMonitor(ctx)
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaults.ShutdownGracePeriod)
		defer cancel()
		if shutErr := srv.Shutdown(shutCtx); shutErr != nil {
			h.log.WarnContext(shutCtx, "fleet hub shutdown error", "error", shutErr)
		}
	}()

	h.log.InfoContext(ctx, "adarga fleet hub listening", "addr", ln.Addr().String())
	if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return fmt.Errorf("serve fleet hub: %w", serveErr)
	}
	return nil
}

func extractBearerToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if tok, ok := strings.CutPrefix(auth, "Bearer "); ok {
		return strings.TrimSpace(tok)
	}
	return strings.TrimSpace(r.Header.Get("X-Adarga-Token"))
}

func (h *Hub) dashboardHandler() http.Handler {
	sub, err := fs.Sub(dashboardFS, "dist")
	if err != nil {
		return http.NotFoundHandler()
	}
	fileSrv := http.FileServerFS(sub)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/_next/static/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if clean == "" || clean == "." {
			fileSrv.ServeHTTP(w, r)
			return
		}
		if _, statErr := fs.Stat(sub, clean); statErr == nil {
			fileSrv.ServeHTTP(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		fileSrv.ServeHTTP(w, r2)
	})
}

func (h *Hub) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Hub) handleSync(w http.ResponseWriter, r *http.Request, _ authIdentity) {
	var req SyncRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	nodeName := sanitizeLogField(req.Node.Name)
	if nodeName == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node.name is required"})
		return
	}

	now := h.clk.Now().UTC()
	h.mu.Lock()
	recovered, resp := h.ingestSyncLocked(r.Context(), &req, nodeName, now)
	h.mu.Unlock()

	if recovered {
		h.emitNodeHealthAlert(r.Context(), nodeName, true, now)
	}
	h.sse.broadcast("sync", nodeName, now)
	writeJSON(w, http.StatusOK, resp)
}

func (h *Hub) ingestSyncLocked(ctx context.Context, req *SyncRequest, nodeName string, now time.Time) (recovered bool, resp SyncResponse) {
	h.purgeExpiredLocked(now)

	req.Node.Name = nodeName
	req.Node.Group = sanitizeLogField(req.Node.Group)
	req.Node.LastSeen = now
	req.Node.Online = true
	if len(h.nodes) < MaxFleetNodes || h.hasNodeLocked(nodeName) {
		h.nodes[nodeName] = req.Node
	}
	if h.offlineAlerted[nodeName] {
		delete(h.offlineAlerted, nodeName)
		recovered = true
		h.recordAuditLocked(ctx, "node_recovered", nodeName, "dead-mans-switch", "node resumed heartbeat telemetry", now)
	}

	changed := false
	for i := range req.LocalBans {
		b := req.LocalBans[i]
		h.enrichBan(&b)
		if h.upsertBanLocked(b, nodeName, now) {
			changed = true
		}
	}
	for i := range req.RecentIncidents {
		inc := req.RecentIncidents[i]
		if inc.NodeName == "" {
			inc.NodeName = nodeName
		}
		h.upsertIncidentLocked(inc)
	}
	if len(req.RecentIncidents) > 0 {
		h.persistIncidentsLocked(ctx)
	}
	if changed {
		h.persistBansLocked(ctx)
	}
	h.recordHistoryPointLocked(ctx, now)

	var cmd *NodeCommand
	if pending, ok := h.commands[nodeName]; ok {
		c := pending
		cmd = &c
		delete(h.commands, nodeName)
	}
	var geoPtr *respond.GeoShieldPolicy
	if pol := h.geoShield.Snapshot(now); pol.Active {
		geoPtr = &pol
	}
	return recovered, SyncResponse{
		Bans:       h.sortedBansLocked(),
		Whitelist:  h.sortedWhitelistLocked(),
		GeoShield:  geoPtr,
		Command:    cmd,
		ServerTime: now,
	}
}

func (h *Hub) handleSnapshot(w http.ResponseWriter, _ *http.Request, id authIdentity) {
	now := h.clk.Now().UTC()
	h.mu.Lock()
	h.purgeExpiredLocked(now)
	nodes := make([]NodeHeartbeat, 0, len(h.nodes))
	for name := range h.nodes {
		n := h.nodes[name]
		n.Online = now.Sub(n.LastSeen) <= h.staleAfter
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	bans := h.sortedBansLocked()
	incidents := h.sortedIncidentsLocked()
	wl := h.sortedWhitelistLocked()
	audit := h.copyAuditLocked()
	history := h.copyHistoryLocked()
	pcaps := h.sortedPCAPsLocked()
	if id.scopeGroup != "" {
		nodes, bans, incidents, pcaps = h.filterSnapshotForScopeLocked(id.scopeGroup, nodes, bans, incidents, pcaps)
		audit = nil
		wl = nil
	}
	h.mu.Unlock()

	writeJSON(w, http.StatusOK, Snapshot{
		HubVersion:   h.version,
		Role:         id.role,
		Actor:        id.actor,
		ScopeGroup:   id.scopeGroup,
		GeoIPEnabled: h.asnDB != nil || h.countryDB != nil,
		GeoShield:    h.geoShield.Snapshot(now),
		ServerTime:   now,
		Nodes:        nodes,
		Bans:         bans,
		Incidents:    incidents,
		Whitelist:    wl,
		Audit:        audit,
		History:      history,
		PCAPs:        pcaps,
	})
}

func (h *Hub) handleAddBan(w http.ResponseWriter, r *http.Request, id authIdentity) {
	var body struct {
		Prefix     string `json:"prefix"`
		TTLSeconds int64  `json:"ttl_seconds"`
		Reason     string `json:"reason"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	prefix, err := parseAddrOrPrefix(body.Prefix)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ttl := clampBanTTL(body.TTLSeconds)
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "operator fleet ban"
	}

	now := h.clk.Now().UTC()
	ban := SharedBan{
		Prefix:     prefix,
		Direction:  protocol.DirectionIngress,
		Reason:     reason,
		SourceNode: id.actor,
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
	}
	h.enrichBan(&ban)

	h.mu.Lock()
	h.purgeExpiredLocked(now)
	h.upsertBanLocked(ban, id.actor, now)
	h.recordAuditLocked(r.Context(), "fleet_ban", prefix.String(), id.actor, fmt.Sprintf("ttl=%s reason=%s", ttl, reason), now)
	h.persistBansLocked(r.Context())
	h.mu.Unlock()
	h.sse.broadcast("ban", prefix.String(), now)

	writeJSON(w, http.StatusOK, ban)
}

func (h *Hub) handleRemoveBan(w http.ResponseWriter, r *http.Request, id authIdentity) {
	h.handleRemovePrefix(w, r, id, func(ctx context.Context, pfx netip.Prefix, actor string, now time.Time) bool {
		_, existed := h.bans[pfx]
		delete(h.bans, pfx)
		if existed {
			h.recordAuditLocked(ctx, "fleet_unban", pfx.String(), actor, "removed from shared fleet banlist", now)
			h.persistBansLocked(ctx)
		}
		return existed
	})
}

func (h *Hub) handleNodeCommand(w http.ResponseWriter, r *http.Request, id authIdentity) {
	name := sanitizeLogField(r.PathValue("name"))
	var body struct {
		Action string `json:"action"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !isValidNodeAction(body.Action) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be panic, resume, notify_test, update, observe_on, observe_off, or upload_pcap"})
		return
	}

	now := h.clk.Now().UTC()
	cmd := NodeCommand{
		Action:   body.Action,
		IssuedAt: now,
		IssuedBy: id.actor,
	}
	h.mu.Lock()
	h.commands[name] = cmd
	h.recordAuditLocked(r.Context(), "node_"+body.Action, name, id.actor, fmt.Sprintf("queued %s command for %s", body.Action, name), now)
	h.mu.Unlock()
	h.sse.broadcast("command", name, now)

	writeJSON(w, http.StatusOK, map[string]any{"queued": true, "node": name, "command": cmd})
}

func (h *Hub) hasNodeLocked(name string) bool {
	_, ok := h.nodes[name]
	return ok
}

func (h *Hub) upsertBanLocked(b SharedBan, fallbackSource string, now time.Time) bool {
	if !b.Prefix.IsValid() || !b.ExpiresAt.After(now) {
		return false
	}
	pfx := b.Prefix.Masked()
	if _, whitelisted := h.whitelist[pfx]; whitelisted {
		return false
	}
	maxExp := now.Add(defaults.MaxRuleTTL)
	if b.ExpiresAt.After(maxExp) {
		b.ExpiresAt = maxExp
	}
	if b.SourceNode == "" {
		b.SourceNode = fallbackSource
	}
	if b.Direction == 0 {
		b.Direction = protocol.DirectionIngress
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = now
	}
	b.Prefix = pfx

	existing, exists := h.bans[b.Prefix]
	if !exists && len(h.bans) >= MaxFleetBans {
		return false
	}
	if exists && !b.ExpiresAt.After(existing.ExpiresAt) {
		return false
	}
	h.bans[b.Prefix] = b
	return true
}

func (h *Hub) purgeExpiredLocked(now time.Time) {
	for pfx := range h.bans {
		if !h.bans[pfx].ExpiresAt.After(now) {
			delete(h.bans, pfx)
		}
	}
}

func (h *Hub) sortedBansLocked() []SharedBan {
	out := make([]SharedBan, 0, len(h.bans))
	for pfx := range h.bans {
		out = append(out, h.bans[pfx])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExpiresAt.After(out[j].ExpiresAt) })
	return out
}

func (h *Hub) loadPersistedBans(ctx context.Context) {
	if h.st == nil {
		return
	}
	var saved []SharedBan
	if err := h.st.GetJSON(ctx, store.BucketMeta, MetaKeySharedBans, &saved); err != nil {
		return
	}
	now := h.clk.Now().UTC()
	for i := range saved {
		h.upsertBanLocked(saved[i], saved[i].SourceNode, now)
	}
}

func (h *Hub) persistBansLocked(ctx context.Context) {
	if h.st == nil {
		return
	}
	if err := h.st.PutJSON(ctx, store.BucketMeta, MetaKeySharedBans, h.sortedBansLocked()); err != nil {
		h.log.WarnContext(ctx, "failed to persist fleet shared bans", "error", err)
	}
}

func decodeJSONBody(r io.Reader, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r, MaxSyncBodyBytes))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	return nil
}

func parseAddrOrPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP or CIDR %q", s)
	}
	return netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()), nil
}

func sanitizeLogField(s string) string {
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.TrimSpace(s)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Default().Warn("fleet hub json encode failed", "error", err)
	}
}
