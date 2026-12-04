package fleet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/api"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/fleet"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
)

type stubCoordinator struct {
	bans     map[netip.Prefix]respond.BanRecord
	disabled bool
	panics   int
	resumes  int
}

func newStubCoordinator() *stubCoordinator {
	return &stubCoordinator{bans: make(map[netip.Prefix]respond.BanRecord)}
}

func (s *stubCoordinator) Handle(_ context.Context, _ []detect.Finding) ([]respond.Decision, error) {
	return nil, nil
}

func (s *stubCoordinator) ManualBan(_ context.Context, prefix netip.Prefix, dir protocol.Direction, ttl time.Duration, reason string) error {
	s.bans[prefix] = respond.BanRecord{
		Rule: firewall.Rule{
			Prefix:    prefix,
			Direction: dir,
			TTL:       ttl,
			Reason:    reason,
		},
		ExpiresAt: time.Now().UTC().Add(ttl),
	}
	return nil
}

func (s *stubCoordinator) ManualUnban(_ context.Context, prefix netip.Prefix) error {
	delete(s.bans, prefix)
	return nil
}

func (s *stubCoordinator) ListBans(_ context.Context) ([]respond.BanRecord, error) {
	out := make([]respond.BanRecord, 0, len(s.bans))
	for pfx := range s.bans {
		out = append(out, s.bans[pfx])
	}
	return out, nil
}

func (s *stubCoordinator) ReconcileStartup(_ context.Context) error { return nil }
func (s *stubCoordinator) Panic(_ context.Context) error            { s.disabled = true; s.panics++; return nil }

func (s *stubCoordinator) Resume(_ context.Context) error {
	s.disabled = false
	s.resumes++
	return nil
}
func (s *stubCoordinator) IsDisabled() bool { return s.disabled }

func TestFleetHubAuthDashboardAndCrossNodeBanSync(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	fc := clock.NewReal()

	if _, err := fleet.NewHub(ctx, fleet.HubOptions{}); err == nil {
		t.Fatal("expected NewHub to reject empty token")
	}

	hub, err := fleet.NewHub(ctx, fleet.HubOptions{
		Token:   "super-secret-fleet-token",
		Version: "2.0.0",
		Clock:   fc,
	})
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	srv := httptest.NewServer(hub.Handler())
	defer srv.Close()

	// 1. Embedded Next.js SOC Dashboard HTML is served without leaking token; API requires Bearer auth.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	var htmlBuf bytes.Buffer
	if _, copyErr := htmlBuf.ReadFrom(resp.Body); copyErr != nil {
		t.Fatalf("read GET / body: %v", copyErr)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(htmlBuf.String(), "Adarga Fleet Hub") {
		t.Fatalf("GET / status=%d missing Next.js dashboard HTML", resp.StatusCode)
	}

	unauth, err := http.Get(srv.URL + "/api/v1/snapshot")
	if err != nil {
		t.Fatalf("GET unauth snapshot: %v", err)
	}
	_ = unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/v1/snapshot status = %d, want 401", unauth.StatusCode)
	}

	// 2. Two VPS nodes ("Thor" and "Odin"): Thor bans an attacker, Hub relays to Odin.
	thorCoord := newStubCoordinator()
	odinCoord := newStubCoordinator()
	attacker := netip.MustParsePrefix("198.51.100.42/32")
	thorCoord.bans[attacker] = respond.BanRecord{
		Rule:      firewall.Rule{Prefix: attacker, Direction: protocol.DirectionIngress, TTL: 15 * time.Minute, Reason: "SSH brute"},
		ExpiresAt: fc.Now().Add(15 * time.Minute),
	}

	thorClient := fleet.NewClient(fleet.ClientOptions{
		HubURL:      srv.URL,
		Token:       "super-secret-fleet-token",
		NodeName:    "Thor",
		HostIP:      "203.0.113.10",
		Version:     "2.0.0",
		ShareBans:   true,
		Coordinator: thorCoord,
		Clock:       fc,
		StatusFn: func(context.Context) api.StatusSnapshot {
			return api.StatusSnapshot{CaptureMode: "xdp_native", ActiveBans: 1}
		},
		MetricsFn: func() api.MetricsSnapshot { return api.MetricsSnapshot{IngressPPS: 420} },
	})
	odinClient := fleet.NewClient(fleet.ClientOptions{
		HubURL:      srv.URL,
		Token:       "super-secret-fleet-token",
		NodeName:    "Odin",
		HostIP:      "203.0.113.20",
		Version:     "2.0.0",
		ShareBans:   true,
		Coordinator: odinCoord,
		Clock:       fc,
	})

	if syncErr := thorClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Thor SyncOnce: %v", syncErr)
	}
	if syncErr := odinClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Odin SyncOnce: %v", syncErr)
	}

	odinRec, applied := odinCoord.bans[attacker]
	if !applied || !strings.HasPrefix(odinRec.Rule.Reason, fleet.FleetReasonPrefix) {
		t.Fatalf("expected Odin to enforce Thor's shared ban %s, got %+v", attacker, odinCoord.bans)
	}

	// 3. Operator sends remote PANIC command to Odin and verifies execution on next sync.
	cmdReq, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/nodes/Odin/command", bytes.NewBufferString(`{"action":"panic"}`))
	if err != nil {
		t.Fatalf("build command req: %v", err)
	}
	cmdReq.Header.Set("Authorization", "Bearer super-secret-fleet-token")
	cmdResp, err := http.DefaultClient.Do(cmdReq)
	if err != nil {
		t.Fatalf("POST node command: %v", err)
	}
	_ = cmdResp.Body.Close()
	if cmdResp.StatusCode != http.StatusOK {
		t.Fatalf("command status = %d, want 200", cmdResp.StatusCode)
	}

	if syncErr := odinClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Odin second SyncOnce: %v", syncErr)
	}
	if !odinCoord.IsDisabled() || odinCoord.panics != 1 {
		t.Fatalf("expected Odin to execute remote panic, got disabled=%v panics=%d", odinCoord.IsDisabled(), odinCoord.panics)
	}

	// 4. Snapshot API returns both nodes and the shared ban.
	snapReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/snapshot", http.NoBody)
	if err != nil {
		t.Fatalf("build snapshot req: %v", err)
	}
	snapReq.Header.Set("Authorization", "Bearer super-secret-fleet-token")
	snapResp, err := http.DefaultClient.Do(snapReq)
	if err != nil {
		t.Fatalf("GET snapshot: %v", err)
	}
	defer func() { _ = snapResp.Body.Close() }()

	var snap fleet.Snapshot
	if decErr := json.NewDecoder(snapResp.Body).Decode(&snap); decErr != nil {
		t.Fatalf("decode snapshot: %v", decErr)
	}
	if len(snap.Nodes) != 2 || len(snap.Bans) != 1 {
		t.Fatalf("snapshot nodes=%d bans=%d, want 2 nodes and 1 shared ban", len(snap.Nodes), len(snap.Bans))
	}
}
