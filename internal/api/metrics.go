package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/hybridmind1337/adarga/internal/defaults"
)

// MetricsSnapshot holds point-in-time read-only telemetry rendered in Prometheus
// text exposition format (v0.0.4) at GET /metrics.
type MetricsSnapshot struct {
	IngressPPS            float64
	IngressBPS            float64
	EgressPPS             float64
	EgressBPS             float64
	DroppedPPS            float64
	ActiveBans            int
	ActiveIncidents       int
	ObserveOnly           bool
	ProtectionDisabled    bool
	ConntrackUtilization  float64
	CaptureSamplesEmitted uint64
	CaptureSamplesDropped uint64
	ActiveXDPFilters      int
}

// MetricsServer exposes strictly read-only Prometheus /metrics and /healthz on
// loopback TCP (defaults.MetricsListenAddr = 127.0.0.1:9477). Mutating routes
// are NEVER registered here.
type MetricsServer struct {
	addr   string
	server *http.Server
	log    *slog.Logger

	mu   sync.RWMutex
	snap MetricsSnapshot
}

// NewMetricsServer constructs a read-only Prometheus metrics HTTP server.
func NewMetricsServer(listenAddr string) *MetricsServer {
	if listenAddr == "" {
		listenAddr = defaults.MetricsListenAddr
	}
	ms := &MetricsServer{addr: listenAddr, log: slog.Default()}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", ms.handleMetrics)
	mux.HandleFunc("GET /healthz", ms.handleHealthz)
	ms.server = &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: httpReadHeaderTimeout,
	}
	return ms
}

// Update atomically publishes the latest telemetry snapshot for Prometheus scrapes.
func (m *MetricsServer) Update(snap MetricsSnapshot) {
	m.mu.Lock()
	m.snap = snap
	m.mu.Unlock()
}

// Snapshot returns the most recently published telemetry snapshot.
func (m *MetricsServer) Snapshot() MetricsSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snap
}

// Handler returns the strictly read-only HTTP handler (for unit testing).
func (m *MetricsServer) Handler() http.Handler {
	return m.server.Handler
}

// ListenAndServe binds loopback TCP and serves /metrics until ctx is cancelled.
func (m *MetricsServer) ListenAndServe(ctx context.Context) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", m.addr)
	if err != nil {
		return fmt.Errorf("listen metrics %q: %w", m.addr, err)
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaults.ShutdownGracePeriod)
		defer cancel()
		if shutErr := m.server.Shutdown(shutCtx); shutErr != nil {
			m.log.WarnContext(shutCtx, "metrics server shutdown error", "error", shutErr)
		}
	}()
	err = m.server.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve metrics: %w", err)
	}
	return nil
}

func (m *MetricsServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte("ok\n")); err != nil {
		m.log.WarnContext(r.Context(), "healthz write failed", "error", err)
	}
}

func (m *MetricsServer) handleMetrics(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	s := m.snap
	m.mu.RUnlock()

	var b strings.Builder
	writeGauge(&b, "adarga_ingress_pps", "Current ingress packets per second.", s.IngressPPS)
	writeGauge(&b, "adarga_ingress_bps", "Current ingress bits per second.", s.IngressBPS)
	writeGauge(&b, "adarga_egress_pps", "Current egress packets per second.", s.EgressPPS)
	writeGauge(&b, "adarga_egress_bps", "Current egress bits per second.", s.EgressBPS)
	writeGauge(&b, "adarga_dropped_pps", "Current dropped packets per second.", s.DroppedPPS)
	writeGauge(&b, "adarga_active_bans", "Current number of active Adarga bans.", float64(s.ActiveBans))
	writeGauge(&b, "adarga_active_incidents", "Current number of active security incidents.", float64(s.ActiveIncidents))
	writeGauge(&b, "adarga_active_xdp_filters", "Current number of installed kernel XDP filters.", float64(s.ActiveXDPFilters))
	writeGauge(&b, "adarga_observe_only", "1 if Adarga is running in observe-only mode, else 0.", boolGauge(s.ObserveOnly))
	writeGauge(&b, "adarga_protection_disabled", "1 if active protection is disabled after panic, else 0.", boolGauge(s.ProtectionDisabled))
	writeGauge(&b, "adarga_conntrack_utilization_ratio", "Kernel conntrack table utilization ratio (0..1).", s.ConntrackUtilization)
	writeCounter(&b, "adarga_capture_samples_emitted_total", "Total packet samples emitted to userspace.", s.CaptureSamplesEmitted)
	writeCounter(&b, "adarga_capture_samples_dropped_total", "Total packet samples dropped by adaptive rate cap.", s.CaptureSamplesDropped)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte(b.String())); err != nil {
		m.log.WarnContext(r.Context(), "metrics write failed", "error", err)
	}
}

func writeGauge(b *strings.Builder, name, help string, val float64) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, val)
}

func writeCounter(b *strings.Builder, name, help string, val uint64) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, val)
}

func boolGauge(v bool) float64 {
	if v {
		return 1
	}
	return 0
}
