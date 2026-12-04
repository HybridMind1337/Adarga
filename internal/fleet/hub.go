package fleet

import (
	"context"
	"crypto/subtle"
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
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
)

//go:embed all:dist
var dashboardFS embed.FS

// ErrMissingToken is returned when starting a Fleet Hub without an auth token.
var ErrMissingToken = errors.New("fleet: hub auth token must not be empty")

// HubOptions configures the Multi-VPS Fleet Hub server.
type HubOptions struct {
	ListenAddr string
	Token      string
	Version    string
	StaleAfter time.Duration
	Store      *store.Store
	Clock      clock.Clock
	Logger     *slog.Logger
}

// Hub coordinates heartbeats, shared TTL-bounded bans, remote panic/resume
// commands, and the embedded SOC Web Dashboard across multiple Adarga VPS nodes.
type Hub struct {
	listenAddr string
	token      string
	version    string
	staleAfter time.Duration
	st         *store.Store
	clk        clock.Clock
	log        *slog.Logger

	mu       sync.Mutex
	nodes    map[string]NodeHeartbeat
	bans     map[netip.Prefix]SharedBan
	commands map[string]NodeCommand
}

// NewHub constructs a Fleet Hub instance. Token is mandatory to prevent
// unauthenticated fleet access or unauthorized ban injection.
func NewHub(ctx context.Context, opts HubOptions) (*Hub, error) {
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		return nil, ErrMissingToken
	}
	addr := opts.ListenAddr
	if addr == "" {
		addr = DefaultHubListenAddr
	}
	stale := opts.StaleAfter
	if stale <= 0 {
		stale = DefaultNodeStaleAfter
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.NewReal()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	h := &Hub{
		listenAddr: addr,
		token:      token,
		version:    opts.Version,
		staleAfter: stale,
		st:         opts.Store,
		clk:        clk,
		log:        logger,
		nodes:      make(map[string]NodeHeartbeat),
		bans:       make(map[netip.Prefix]SharedBan),
		commands:   make(map[string]NodeCommand),
	}
	h.loadPersistedBans(ctx)
	return h, nil
}

// Handler returns the HTTP handler mux for embedding or testing.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", h.dashboardHandler())
	mux.HandleFunc("GET /healthz", h.handleHealth)
	mux.HandleFunc("POST /api/v1/sync", h.withAuth(h.handleSync))
	mux.HandleFunc("GET /api/v1/snapshot", h.withAuth(h.handleSnapshot))
	mux.HandleFunc("POST /api/v1/bans", h.withAuth(h.handleAddBan))
	mux.HandleFunc("POST /api/v1/bans/remove", h.withAuth(h.handleRemoveBan))
	mux.HandleFunc("POST /api/v1/nodes/{name}/command", h.withAuth(h.handleNodeCommand))
	return mux
}

const hubReadHeaderTimeout = 10 * time.Second

// ListenAndServe binds the Hub HTTP server and blocks until ctx is cancelled.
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

func (h *Hub) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		provided := extractBearerToken(r)
		if subtle.ConstantTimeCompare([]byte(provided), []byte(h.token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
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
		// Serve exported root index.html for client-side routes.
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		fileSrv.ServeHTTP(w, r2)
	})
}

func (h *Hub) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Hub) handleSync(w http.ResponseWriter, r *http.Request) {
	var req SyncRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	nodeName := strings.TrimSpace(req.Node.Name)
	if nodeName == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node.name is required"})
		return
	}

	now := h.clk.Now().UTC()
	h.mu.Lock()
	h.purgeExpiredLocked(now)

	req.Node.Name = nodeName
	req.Node.LastSeen = now
	req.Node.Online = true
	if len(h.nodes) < MaxFleetNodes || h.hasNodeLocked(nodeName) {
		h.nodes[nodeName] = req.Node
	}

	changed := false
	for _, b := range req.LocalBans {
		if h.upsertBanLocked(b, nodeName, now) {
			changed = true
		}
	}
	if changed {
		h.persistBansLocked(r.Context())
	}

	var cmd *NodeCommand
	if pending, ok := h.commands[nodeName]; ok {
		c := pending
		cmd = &c
		delete(h.commands, nodeName)
	}
	bans := h.sortedBansLocked()
	h.mu.Unlock()

	writeJSON(w, http.StatusOK, SyncResponse{
		Bans:       bans,
		Command:    cmd,
		ServerTime: now,
	})
}

func (h *Hub) handleSnapshot(w http.ResponseWriter, _ *http.Request) {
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
	h.mu.Unlock()

	writeJSON(w, http.StatusOK, Snapshot{
		HubVersion: h.version,
		ServerTime: now,
		Nodes:      nodes,
		Bans:       bans,
	})
}

func (h *Hub) handleAddBan(w http.ResponseWriter, r *http.Request) {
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
	ttl := time.Duration(body.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = DefaultFleetBanTTL
	}
	if ttl > defaults.MaxRuleTTL {
		ttl = defaults.MaxRuleTTL
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "operator fleet ban"
	}

	now := h.clk.Now().UTC()
	ban := SharedBan{
		Prefix:     prefix,
		Direction:  protocol.DirectionIngress,
		Reason:     reason,
		SourceNode: "hub-operator",
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
	}

	h.mu.Lock()
	h.purgeExpiredLocked(now)
	h.upsertBanLocked(ban, "hub-operator", now)
	h.persistBansLocked(r.Context())
	h.mu.Unlock()

	writeJSON(w, http.StatusOK, ban)
}

func (h *Hub) handleRemoveBan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Prefix string `json:"prefix"`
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

	h.mu.Lock()
	_, existed := h.bans[prefix]
	delete(h.bans, prefix)
	if existed {
		h.persistBansLocked(r.Context())
	}
	h.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"removed": existed, "prefix": prefix.String()})
}

func (h *Hub) handleNodeCommand(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	var body struct {
		Action string `json:"action"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Action != "panic" && body.Action != "resume" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be panic or resume"})
		return
	}

	cmd := NodeCommand{
		Action:   body.Action,
		IssuedAt: h.clk.Now().UTC(),
		IssuedBy: "hub-operator",
	}
	h.mu.Lock()
	h.commands[name] = cmd
	h.mu.Unlock()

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
	b.Prefix = b.Prefix.Masked()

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
	for pfx, b := range h.bans {
		if !b.ExpiresAt.After(now) {
			delete(h.bans, pfx)
		}
	}
}

func (h *Hub) sortedBansLocked() []SharedBan {
	out := make([]SharedBan, 0, len(h.bans))
	for _, b := range h.bans {
		out = append(out, b)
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
	for _, b := range saved {
		h.upsertBanLocked(b, b.SourceNode, now)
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

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Default().Warn("fleet hub json encode failed", "error", err)
	}
}
