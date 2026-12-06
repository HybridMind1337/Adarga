// Package api implements Adarga's split local API boundary:
//   - Privileged mutating control API over a root-owned Unix domain socket
//     (/run/adarga/adarga.sock, 0600) verified via Linux SO_PEERCRED (uid == 0).
//   - Strictly read-only Prometheus /metrics endpoint on 127.0.0.1:9477.
package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/forensics"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

const (
	httpReadHeaderTimeout = 5 * time.Second
	maxControlBodyBytes   = 1 << 20 // 1 MiB
	defaultIncidentLimit  = 50
)

type peerUIDKey struct{}

// StatusSnapshot reports live daemon operational, traffic, and self-learning state for GET /v1/status.
type StatusSnapshot struct {
	Version              string        `json:"version"`
	Uptime               time.Duration `json:"uptime"`
	FirewallBackend      string        `json:"firewall_backend"`
	CaptureMode          string        `json:"capture_mode"`
	EgressMode           string        `json:"egress_mode"`
	ObserveOnly          bool          `json:"observe_only"`
	ProtectionDisabled   bool          `json:"protection_disabled"`
	ActiveBans           int           `json:"active_bans"`
	ActiveIncidents      int           `json:"active_incidents"`
	IngressPPS           float64       `json:"ingress_pps,omitempty"`
	IngressBPS           float64       `json:"ingress_bps,omitempty"`
	EgressPPS            float64       `json:"egress_pps,omitempty"`
	DroppedPPS           float64       `json:"dropped_pps,omitempty"`
	ActiveXDPFilters     int           `json:"active_xdp_filters,omitempty"`
	ConntrackUtilization float64       `json:"conntrack_utilization,omitempty"`
	ProtectedPlayers     int           `json:"protected_players,omitempty"`
	BaselineReadinessPct int           `json:"baseline_readiness_pct,omitempty"`
	TrustedRegulars      int           `json:"trusted_regulars,omitempty"`
	OutboundPeers        int           `json:"outbound_peers,omitempty"`
	AutoTuneAdjustments  int           `json:"auto_tune_adjustments,omitempty"`
	WarmupPorts          []uint16      `json:"warmup_ports,omitempty"`
	StartedAt            time.Time     `json:"started_at"`
}

// ControlDeps injects all subsystems wired into the privileged Unix control API.
type ControlDeps struct {
	SocketPath      string
	RequireRootUID  bool
	AllowedUID      *uint32 // Optional override for non-root integration tests.
	Coordinator     respond.Coordinator
	Whitelist       *whitelist.List
	SyncWhitelistFn func(ctx context.Context) error
	Incidents       *forensics.IncidentRepository
	Notifier        notify.Notifier
	StatusFn        func(ctx context.Context) StatusSnapshot
	UpdateFn        func(ctx context.Context) (string, error)
	Logger          *slog.Logger
}

// ControlServer serves privileged control endpoints exclusively over a Unix socket.
type ControlServer struct {
	deps   ControlDeps
	server *http.Server
	log    *slog.Logger
}

// NewControlServer builds a ControlServer enforcing peer UID verification on every request.
func NewControlServer(deps ControlDeps) *ControlServer {
	if deps.SocketPath == "" {
		deps.SocketPath = defaults.ControlSocketPath
	}
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}

	cs := &ControlServer{
		deps: deps,
		log:  deps.Logger,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", cs.handleStatus)
	mux.HandleFunc("GET /v1/incidents", cs.handleListIncidents)
	mux.HandleFunc("GET /v1/bans", cs.handleListBans)
	mux.HandleFunc("POST /v1/bans", cs.handleBan)
	mux.HandleFunc("DELETE /v1/bans", cs.handleUnban)
	mux.HandleFunc("GET /v1/whitelist", cs.handleListWhitelist)
	mux.HandleFunc("POST /v1/whitelist", cs.handleAddWhitelist)
	mux.HandleFunc("DELETE /v1/whitelist", cs.handleRemoveWhitelist)
	mux.HandleFunc("POST /v1/panic", cs.handlePanic)
	mux.HandleFunc("POST /v1/resume", cs.handleResume)
	mux.HandleFunc("POST /v1/notify/test", cs.handleNotifyTest)
	mux.HandleFunc("POST /v1/update", cs.handleUpdate)

	cs.server = &http.Server{
		Handler:           cs.requireAuthorizedPeer(mux),
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uid, ok, err := extractPeerUID(c)
			if err != nil || !ok {
				return ctx
			}
			return context.WithValue(ctx, peerUIDKey{}, uid)
		},
	}
	return cs
}

// ListenAndServe creates the root-only Unix socket (0600) and serves requests until ctx is cancelled.
func (s *ControlServer) ListenAndServe(ctx context.Context) error {
	sockPath := filepath.Clean(s.deps.SocketPath)
	if err := os.MkdirAll(filepath.Dir(sockPath), defaults.ControlSocketDirMode); err != nil {
		return fmt.Errorf("create control socket dir: %w", err)
	}
	// Remove stale socket left behind by an unclean crash.
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale control socket %q: %w", sockPath, err)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen control socket %q: %w", sockPath, err)
	}
	if chmodErr := os.Chmod(sockPath, defaults.ControlSocketMode); chmodErr != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod control socket %q: %w", sockPath, chmodErr)
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaults.ShutdownGracePeriod)
		defer cancel()
		if shutErr := s.server.Shutdown(shutCtx); shutErr != nil {
			s.log.WarnContext(shutCtx, "control server shutdown error", "error", shutErr)
		}
	}()

	err = s.server.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve control socket: %w", err)
	}
	return nil
}

// Handler returns the HTTP handler wrapped with peer-credential authorization (for testing).
func (s *ControlServer) Handler() http.Handler {
	return s.server.Handler
}

func (s *ControlServer) requireAuthorizedPeer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.deps.RequireRootUID && s.deps.AllowedUID == nil {
			next.ServeHTTP(w, r)
			return
		}
		uid, ok := r.Context().Value(peerUIDKey{}).(uint32)
		if !ok {
			http.Error(w, "forbidden: peer credentials unavailable", http.StatusForbidden)
			return
		}
		expected := uint32(0)
		if s.deps.AllowedUID != nil {
			expected = *s.deps.AllowedUID
		}
		if uid != expected {
			http.Error(w, fmt.Sprintf("forbidden: uid %d is not authorized (uid %d required)", uid, expected), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
