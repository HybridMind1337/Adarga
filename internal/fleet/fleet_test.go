package fleet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/api"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/fleet"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/notify"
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

type stubNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (n *stubNotifier) Send(_ context.Context, ev notify.Event) error {
	n.mu.Lock()
	n.events = append(n.events, ev)
	n.mu.Unlock()
	return nil
}

func (n *stubNotifier) Name() string                                   { return "stub" }
func (n *stubNotifier) Test(_ context.Context, _ notify.Channel) error { return nil }

func TestFleetHubV23RBACDeadMansSwitchWhitelistBulkBanAndSync(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	fc := clock.NewReal()
	notif := &stubNotifier{}

	if _, err := fleet.NewHub(ctx, fleet.HubOptions{}); err == nil {
		t.Fatal("expected NewHub to reject empty token")
	}

	hub, err := fleet.NewHub(ctx, fleet.HubOptions{
		Token:       "admin-secret-token",
		ViewerToken: "viewer-readonly-token",
		Version:     "2.3.0",
		StaleAfter:  50 * time.Millisecond,
		Notifier:    notif,
		Clock:       fc,
	})
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	srv := httptest.NewServer(hub.Handler())
	defer srv.Close()

	// 1. Embedded Next.js SOC Dashboard HTML is served; unauthenticated API is 401.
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

	// 2. Viewer RBAC: GET /api/v1/snapshot succeeds with role="viewer", mutating POST returns 403.
	viewerSnapReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/snapshot", http.NoBody)
	if err != nil {
		t.Fatalf("viewer snapshot req: %v", err)
	}
	viewerSnapReq.Header.Set("Authorization", "Bearer viewer-readonly-token")
	viewerSnapResp, err := http.DefaultClient.Do(viewerSnapReq)
	if err != nil {
		t.Fatalf("viewer snapshot: %v", err)
	}
	var viewerSnap fleet.Snapshot
	if decErr := json.NewDecoder(viewerSnapResp.Body).Decode(&viewerSnap); decErr != nil {
		t.Fatalf("decode viewer snapshot: %v", decErr)
	}
	_ = viewerSnapResp.Body.Close()
	if viewerSnapResp.StatusCode != http.StatusOK || viewerSnap.Role != fleet.RoleViewer {
		t.Fatalf("viewer snapshot = (%d, role=%q), want (200, viewer)", viewerSnapResp.StatusCode, viewerSnap.Role)
	}

	viewerMutReq, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/bans", bytes.NewBufferString(`{"prefix":"198.51.100.1"}`))
	if err != nil {
		t.Fatalf("viewer mut req: %v", err)
	}
	viewerMutReq.Header.Set("Authorization", "Bearer viewer-readonly-token")
	viewerMutResp, err := http.DefaultClient.Do(viewerMutReq)
	if err != nil {
		t.Fatalf("viewer mut: %v", err)
	}
	_ = viewerMutResp.Body.Close()
	if viewerMutResp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer POST /api/v1/bans status = %d, want 403", viewerMutResp.StatusCode)
	}

	// 3. Admin adds fleet whitelist + bulk bans.
	doAdminPOST := func(path, body string) {
		t.Helper()
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, bytes.NewBufferString(body))
		if rErr != nil {
			t.Fatalf("build %s: %v", path, rErr)
		}
		req.Header.Set("Authorization", "Bearer admin-secret-token")
		r, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatalf("POST %s: %v", path, doErr)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status = %d, want 200", path, r.StatusCode)
		}
	}
	doAdminPOST("/api/v1/whitelist", `{"prefix":"203.0.113.5/32","reason":"office bastion"}`)
	doAdminPOST("/api/v1/bans/bulk", `{"prefixes":["198.51.100.10","198.51.100.11"],"ttl_seconds":900,"reason":"bulk test"}`)

	// 4. Two VPS nodes ("Thor" and "Odin"): Thor syncs services + incidents + bans; Odin receives whitelist + bans + remote update/notify_test.
	thorCoord := newStubCoordinator()
	odinCoord := newStubCoordinator()
	var (
		odinWLCount     int
		odinNotifyTests int
		odinUpdates     int
		odinObserve     bool
	)
	attacker := netip.MustParsePrefix("198.51.100.42/32")
	thorCoord.bans[attacker] = respond.BanRecord{
		Rule:      firewall.Rule{Prefix: attacker, Direction: protocol.DirectionIngress, TTL: 15 * time.Minute, Reason: "SSH brute"},
		ExpiresAt: fc.Now().Add(15 * time.Minute),
	}

	thorClient := fleet.NewClient(fleet.ClientOptions{
		HubURL:      srv.URL,
		Token:       "admin-secret-token",
		NodeName:    "Thor",
		HostIP:      "203.0.113.10",
		Version:     "2.3.0",
		ShareBans:   true,
		Coordinator: thorCoord,
		Clock:       fc,
		StatusFn: func(context.Context) api.StatusSnapshot {
			return api.StatusSnapshot{CaptureMode: "xdp_native", ActiveBans: 1}
		},
		MetricsFn: func() api.MetricsSnapshot { return api.MetricsSnapshot{IngressPPS: 420, DroppedPPS: 15} },
		ServicesFn: func() []fleet.NodeService {
			return []fleet.NodeService{{ID: "tcp:22", Port: 22, Transport: "tcp", Protocol: "ssh", Process: "sshd", Confirmed: true}}
		},
		IncidentsFn: func() []fleet.SharedIncident {
			return []fleet.SharedIncident{{
				ID: "inc-thor-1", NodeName: "Thor", Detector: "net_syn_flood", Category: "syn_flood", Severity: "critical",
				DstPort: 443, Observed: 1500, Baseline: 50, Threshold: 400, Confidence: 0.98, Summary: "SYN flood", StartedAt: fc.Now(),
			}}
		},
	})
	odinClient := fleet.NewClient(fleet.ClientOptions{
		HubURL:      srv.URL,
		Token:       "admin-secret-token",
		NodeName:    "Odin",
		HostIP:      "203.0.113.20",
		Version:     "2.2.0",
		ShareBans:   true,
		Coordinator: odinCoord,
		Clock:       fc,
		ApplyWhitelistFn: func(_ context.Context, entries []fleet.WhitelistEntry) error {
			odinWLCount = len(entries)
			return nil
		},
		NotifyTestFn: func(_ context.Context) error { odinNotifyTests++; return nil },
		UpdateFn:     func(_ context.Context) (string, error) { odinUpdates++; return "updated", nil },
		SetObserveFn: func(v bool) { odinObserve = v },
	})

	if syncErr := thorClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Thor SyncOnce: %v", syncErr)
	}
	if syncErr := odinClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Odin SyncOnce: %v", syncErr)
	}

	if _, applied := odinCoord.bans[attacker]; !applied {
		t.Fatalf("expected Odin to enforce Thor's shared ban %s", attacker)
	}
	if odinWLCount != 1 {
		t.Fatalf("expected Odin to receive 1 fleet whitelist entry, got %d", odinWLCount)
	}

	// 5. Remote notify_test and update commands on Odin.
	doAdminPOST("/api/v1/nodes/Odin/command", `{"action":"notify_test"}`)
	if syncErr := odinClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Odin notify_test SyncOnce: %v", syncErr)
	}
	doAdminPOST("/api/v1/nodes/Odin/command", `{"action":"update"}`)
	if syncErr := odinClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Odin update SyncOnce: %v", syncErr)
	}
	if odinNotifyTests != 1 || odinUpdates != 1 {
		t.Fatalf("expected notify_test=1 update=1, got %d/%d", odinNotifyTests, odinUpdates)
	}

	doAdminPOST("/api/v1/nodes/Odin/command", `{"action":"observe_on"}`)
	if syncErr := odinClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Odin observe_on SyncOnce: %v", syncErr)
	}
	if !odinObserve {
		t.Fatal("expected observe_on command to enable observe-only mode on Odin")
	}
	doAdminPOST("/api/v1/nodes/Odin/command", `{"action":"observe_off"}`)
	if syncErr := odinClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Odin observe_off SyncOnce: %v", syncErr)
	}
	if odinObserve {
		t.Fatal("expected observe_off command to disable observe-only mode on Odin")
	}

	// 6. Dead Man's Switch offline alert + recovery alert.
	time.Sleep(75 * time.Millisecond)
	offline := hub.CheckDeadNodes(ctx)
	if len(offline) == 0 {
		t.Fatal("expected Dead Man's Switch to detect stale nodes")
	}
	if syncErr := thorClient.SyncOnce(ctx); syncErr != nil {
		t.Fatalf("Thor recovery SyncOnce: %v", syncErr)
	}
	notif.mu.Lock()
	evCount := len(notif.events)
	notif.mu.Unlock()
	if evCount < 2 {
		t.Fatalf("expected offline + recovery alerts from Dead Man's Switch, got %d", evCount)
	}

	// 7. Admin snapshot contains nodes, 3 bans, 1 incident, 1 whitelist, and audit entries.
	snapReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/snapshot", http.NoBody)
	if err != nil {
		t.Fatalf("admin snapshot req: %v", err)
	}
	snapReq.Header.Set("Authorization", "Bearer admin-secret-token")
	snapResp, err := http.DefaultClient.Do(snapReq)
	if err != nil {
		t.Fatalf("admin snapshot: %v", err)
	}
	defer func() { _ = snapResp.Body.Close() }()

	var snap fleet.Snapshot
	if decErr := json.NewDecoder(snapResp.Body).Decode(&snap); decErr != nil {
		t.Fatalf("decode admin snapshot: %v", decErr)
	}
	if snap.Role != fleet.RoleAdmin || len(snap.Nodes) != 2 || len(snap.Bans) != 3 || len(snap.Incidents) != 1 || len(snap.Whitelist) != 1 || len(snap.Audit) == 0 {
		t.Fatalf("unexpected admin snapshot counts: role=%s nodes=%d bans=%d incidents=%d whitelist=%d audit=%d",
			snap.Role, len(snap.Nodes), len(snap.Bans), len(snap.Incidents), len(snap.Whitelist), len(snap.Audit))
	}
}
