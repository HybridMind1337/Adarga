package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/api"
	"github.com/hybridmind1337/adarga/internal/cli"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/forensics"
	"github.com/hybridmind1337/adarga/internal/incident"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

type stubCoordinator struct {
	bans     []respond.BanRecord
	disabled bool
}

func (s *stubCoordinator) Handle(_ context.Context, _ []detect.Finding) ([]respond.Decision, error) {
	return nil, nil
}

func (s *stubCoordinator) ManualBan(_ context.Context, pfx netip.Prefix, dir protocol.Direction, ttl time.Duration, reason string) error {
	var rec respond.BanRecord
	rec.Rule.Action = firewall.ActionDrop
	rec.Rule.Prefix = pfx
	rec.Rule.Direction = dir
	rec.Rule.Reason = reason
	rec.ExpiresAt = time.Now().UTC().Add(ttl)
	s.bans = append(s.bans, rec)
	return nil
}

func (s *stubCoordinator) ManualUnban(_ context.Context, pfx netip.Prefix) error {
	out := s.bans[:0]
	for i := range s.bans {
		if s.bans[i].Rule.Prefix != pfx {
			out = append(out, s.bans[i])
		}
	}
	s.bans = out
	return nil
}

func (s *stubCoordinator) ListBans(_ context.Context) ([]respond.BanRecord, error) {
	return s.bans, nil
}

func (s *stubCoordinator) ReconcileStartup(_ context.Context) error { return nil }
func (s *stubCoordinator) Panic(_ context.Context) error            { s.disabled = true; return nil }

func (s *stubCoordinator) Resume(_ context.Context) error { s.disabled = false; return nil }
func (s *stubCoordinator) IsDisabled() bool               { return s.disabled }

type stubNotifier struct{}

func (stubNotifier) Name() string                                   { return "stub" }
func (stubNotifier) Send(_ context.Context, _ notify.Event) error   { return nil }
func (stubNotifier) Test(_ context.Context, _ notify.Channel) error { return nil }

func TestControlSocketEndToEndAndPeerAuthRejection(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "adarga.db"), store.Options{})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	}()

	repo := forensics.NewIncidentRepository(st)
	inc := incident.New("inc-1", detect.Finding{
		Detector:  "d",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Evidence:  detect.Evidence{Summary: "flood"},
	}, time.Now().UTC(), defaults.MaxTimelineEntries)
	if saveErr := repo.Save(ctx, forensics.Record{Incident: *inc}); saveErr != nil {
		t.Fatalf("save incident: %v", saveErr)
	}

	wl, err := whitelist.New(ctx, nil, nil)
	if err != nil {
		t.Fatalf("new whitelist: %v", err)
	}
	coord := &stubCoordinator{}
	sockPath := filepath.Join(t.TempDir(), "adarga.sock")
	srv := api.NewControlServer(api.ControlDeps{
		SocketPath:  sockPath,
		Coordinator: coord,
		Whitelist:   wl,
		Incidents:   repo,
		Notifier:    stubNotifier{},
		StatusFn: func(_ context.Context) api.StatusSnapshot {
			return api.StatusSnapshot{Version: "test", FirewallBackend: "nftables", ActiveBans: len(coord.bans)}
		},
	})

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(ctx) }()

	// Wait briefly for Unix socket to appear.
	client := cli.NewSocketClient(sockPath)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var out bytes.Buffer
		cmd := cli.NewRootCmd(cli.RootOptions{Client: client, Out: &out, ErrOut: &out})
		cmd.SetArgs([]string{"bans"})
		if cmd.Execute() == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	runCLI := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := cli.NewRootCmd(cli.RootOptions{Client: client, Out: &out, ErrOut: &out})
		cmd.SetArgs(args)
		if execErr := cmd.Execute(); execErr != nil {
			t.Fatalf("adarga %v failed: %v", args, execErr)
		}
		return out.String()
	}

	runCLI("ban", "198.51.100.11", "--ttl", "10m")
	if got := runCLI("bans"); !strings.Contains(got, "198.51.100.11/32") {
		t.Fatalf("expected active ban in output, got %q", got)
	}
	runCLI("unban", "198.51.100.11")
	runCLI("whitelist", "add", "203.0.113.9/32")
	if got := runCLI("whitelist", "list"); !strings.Contains(got, "203.0.113.9/32") {
		t.Fatalf("expected whitelist entry, got %q", got)
	}
	runCLI("panic")
	if !coord.IsDisabled() {
		t.Fatal("panic must disable protection")
	}
	runCLI("resume")
	if coord.IsDisabled() {
		t.Fatal("resume must re-enable protection")
	}
	if got := runCLI("notify", "test"); !strings.Contains(got, "channel critical : ok") {
		t.Fatalf("unexpected notify test output: %q", got)
	}

	// Verify peer authorization middleware rejects requests missing valid peer credentials when RequireRootUID is true.
	authSrv := api.NewControlServer(api.ControlDeps{RequireRootUID: true, Coordinator: coord})
	req := httptest.NewRequest(http.MethodPost, "/v1/panic", http.NoBody)
	rec := httptest.NewRecorder()
	authSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated request status = %d, want 403 Forbidden", rec.Code)
	}

	cancel()
	if serveErr := <-errCh; serveErr != nil {
		t.Fatalf("ControlServer exited with error: %v", serveErr)
	}
}

func TestMetricsServerIsStrictlyReadOnlyPrometheus(t *testing.T) {
	t.Parallel()

	ms := api.NewMetricsServer("127.0.0.1:0")
	ms.Update(api.MetricsSnapshot{
		IngressPPS:            1234.5,
		IngressBPS:            987654,
		ActiveBans:            7,
		ActiveIncidents:       1,
		ActiveXDPFilters:      2,
		ConntrackUtilization:  0.42,
		CaptureSamplesEmitted: 500,
		CaptureSamplesDropped: 3,
	})

	req := httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody)
	rec := httptest.NewRecorder()
	ms.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"# TYPE adarga_ingress_pps gauge",
		"adarga_ingress_pps 1234.5",
		"adarga_active_bans 7",
		"# TYPE adarga_capture_samples_dropped_total counter",
		"adarga_capture_samples_dropped_total 3",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q:\n%s", want, body)
		}
	}

	// Mutating endpoints MUST NOT exist on the TCP metrics server.
	for _, bad := range []struct{ method, path string }{
		{http.MethodPost, "/v1/bans"},
		{http.MethodPost, "/v1/panic"},
		{http.MethodPost, "/metrics"},
	} {
		mReq := httptest.NewRequest(bad.method, bad.path, bytes.NewReader([]byte(`{}`)))
		mRec := httptest.NewRecorder()
		ms.Handler().ServeHTTP(mRec, mReq)
		if mRec.Code == http.StatusOK {
			t.Fatalf("mutating %s %s must be rejected on read-only metrics server", bad.method, bad.path)
		}
	}

	// Verify GET /v1/incidents JSON shape directly through ControlServer handler.
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "inc.db"), store.Options{})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	}()
	cs := api.NewControlServer(api.ControlDeps{Incidents: forensics.NewIncidentRepository(st)})
	incRec := httptest.NewRecorder()
	cs.Handler().ServeHTTP(incRec, httptest.NewRequest(http.MethodGet, "/v1/incidents", http.NoBody))
	var decoded []forensics.Record
	if decErr := json.Unmarshal(incRec.Body.Bytes(), &decoded); decErr != nil {
		t.Fatalf("decode /v1/incidents failed: %v", decErr)
	}
}
