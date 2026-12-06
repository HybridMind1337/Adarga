package fleet_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hybridmind1337/adarga/internal/fleet"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
)

func mustReq(ctx context.Context, t *testing.T, method, url, token string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		t.Fatalf("NewRequestWithContext %s %s: %v", method, url, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

func TestHubV26PersistenceOperatorsGeoShieldSSEAndPCAP(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "hub.db")
	st, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	fc := clock.NewReal()
	ops := fleet.ParseOperatorTokens("enriko:tok-enriko,alex:tok-alex")
	hub, err := fleet.NewHub(ctx, fleet.HubOptions{
		Token:          "root-token",
		ViewerToken:    "view-token",
		OperatorTokens: ops,
		Version:        "v2.6.0",
		Store:          st,
		Clock:          fc,
	})
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	srv := httptest.NewServer(hub.Handler())
	defer srv.Close()

	// 1. Named operator activates GeoIP/ASN Emergency Shield -> attributed to "enriko".
	geoReq := mustReq(ctx, t, http.MethodPost, srv.URL+"/api/v1/geoshield", "tok-enriko",
		strings.NewReader(`{"allowed_countries":["BG","DE"],"allowed_asns":[6802],"ttl_seconds":900,"reason":"botnet wave"}`))
	geoReq.Header.Set("Content-Type", "application/json")
	geoResp, err := http.DefaultClient.Do(geoReq)
	if err != nil || geoResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/geoshield failed: err=%v status=%v", err, geoResp)
	}
	_ = geoResp.Body.Close()

	// 2. Node syncs an incident + telemetry -> receives active GeoShield + persists history & incident.
	syncBody, err := json.Marshal(fleet.SyncRequest{
		Node: fleet.NodeHeartbeat{Name: "thor", IngressPPS: 12000, IngressBPS: 5000000},
		RecentIncidents: []fleet.SharedIncident{
			{ID: "inc-thor-1", NodeName: "thor", Detector: "net_game_query", Severity: "high", Summary: "A2S flood", StartedAt: fc.Now()},
		},
	})
	if err != nil {
		t.Fatalf("marshal sync body: %v", err)
	}
	syncReq := mustReq(ctx, t, http.MethodPost, srv.URL+"/api/v1/sync", "root-token", bytes.NewReader(syncBody))
	syncResp, err := http.DefaultClient.Do(syncReq)
	if err != nil || syncResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/sync failed: err=%v", err)
	}
	var sr fleet.SyncResponse
	if decErr := json.NewDecoder(syncResp.Body).Decode(&sr); decErr != nil {
		t.Fatalf("decode sync resp: %v", decErr)
	}
	_ = syncResp.Body.Close()
	if sr.GeoShield == nil || !sr.GeoShield.Active || len(sr.GeoShield.AllowedCountries) != 2 {
		t.Fatalf("expected active GeoShield in SyncResponse, got: %+v", sr.GeoShield)
	}

	// 3. Upload & download a PCAP snapshot with strict ID/content checks.
	pcapBytes := []byte{0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00}
	upReq := mustReq(ctx, t, http.MethodPost, srv.URL+"/api/v1/pcaps/upload", "root-token", bytes.NewReader(pcapBytes))
	upReq.Header.Set("X-Adarga-Node", "thor")
	upReq.Header.Set("X-Adarga-Filename", "attack-27015.pcap")
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusOK {
		t.Fatalf("upload pcap failed: err=%v status=%d", err, upResp.StatusCode)
	}
	var meta fleet.PCAPMeta
	if decErr := json.NewDecoder(upResp.Body).Decode(&meta); decErr != nil {
		t.Fatalf("decode pcap meta: %v", decErr)
	}
	_ = upResp.Body.Close()

	dlReq := mustReq(ctx, t, http.MethodGet, srv.URL+"/api/v1/pcaps/"+meta.ID, "view-token", http.NoBody)
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil || dlResp.StatusCode != http.StatusOK {
		t.Fatalf("download pcap failed: err=%v status=%d", err, dlResp.StatusCode)
	}
	_ = dlResp.Body.Close()

	// 4. Live SSE stream connects and emits initial "connected" event.
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseReq := mustReq(sseCtx, t, http.MethodGet, srv.URL+"/api/v1/events", "tok-alex", http.NoBody)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE /api/v1/events failed: err=%v", err)
	}
	line, readErr := bufio.NewReader(sseResp.Body).ReadString('\n')
	sseCancel()
	_ = sseResp.Body.Close()
	if readErr != nil || !strings.Contains(line, "event: connected") {
		t.Fatalf("expected SSE connected frame, got %q (err=%v)", line, readErr)
	}

	// 4b. Fleet-wide bulk command queues action for all registered nodes.
	bulkReq := mustReq(ctx, t, http.MethodPost, srv.URL+"/api/v1/nodes/all/command", "tok-enriko",
		strings.NewReader(`{"action":"observe_on"}`))
	bulkReq.Header.Set("Content-Type", "application/json")
	bulkResp, err := http.DefaultClient.Do(bulkReq)
	if err != nil || bulkResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/nodes/all/command failed: err=%v status=%v", err, bulkResp)
	}
	var bulkRes struct {
		Queued int `json:"queued"`
	}
	if decErr := json.NewDecoder(bulkResp.Body).Decode(&bulkRes); decErr != nil {
		t.Fatalf("decode bulk resp: %v", decErr)
	}
	_ = bulkResp.Body.Close()
	if bulkRes.Queued != 1 {
		t.Fatalf("expected 1 queued bulk command, got %d", bulkRes.Queued)
	}

	// 5. Simulate Hub restart on same bbolt store -> incidents, history, geoshield, and actor attribution survive!
	hub2, err := fleet.NewHub(ctx, fleet.HubOptions{
		Token:          "root-token",
		OperatorTokens: ops,
		Store:          st,
		Clock:          fc,
	})
	if err != nil {
		t.Fatalf("restarted NewHub: %v", err)
	}
	srv2 := httptest.NewServer(hub2.Handler())
	defer srv2.Close()

	snapReq := mustReq(ctx, t, http.MethodGet, srv2.URL+"/api/v1/snapshot", "tok-enriko", http.NoBody)
	snapResp, err := http.DefaultClient.Do(snapReq)
	if err != nil || snapResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/snapshot after restart failed: err=%v", err)
	}
	var snap fleet.Snapshot
	if decErr := json.NewDecoder(snapResp.Body).Decode(&snap); decErr != nil {
		t.Fatalf("decode snapshot: %v", decErr)
	}
	_ = snapResp.Body.Close()

	if snap.Actor != "enriko" {
		t.Fatalf("expected actor 'enriko', got %q", snap.Actor)
	}
	if !snap.GeoShield.Active || snap.GeoShield.IssuedBy != "enriko" {
		t.Fatalf("expected persisted GeoShield issued by enriko, got %+v", snap.GeoShield)
	}
	if len(snap.Incidents) != 1 || len(snap.History) != 1 {
		t.Fatalf("expected persisted incidents(1) and history(1), got inc=%d hist=%d", len(snap.Incidents), len(snap.History))
	}
}

func TestHubV30MultiTenantScopedRBAC(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	fc := clock.NewReal()
	tenants := fleet.ParseTenantViewers("client-bg:BG-Sofia:tok-bg,client-de:DE-Falkenstein:tok-de")
	if len(tenants) != 2 {
		t.Fatalf("expected 2 parsed tenant viewers, got %d", len(tenants))
	}

	hub, err := fleet.NewHub(ctx, fleet.HubOptions{
		Token:         "root-token",
		TenantViewers: tenants,
		Version:       "v3.0.0",
		Clock:         fc,
	})
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	srv := httptest.NewServer(hub.Handler())
	defer srv.Close()

	// Sync two nodes in distinct tenant groups, each with an incident and a ban.
	syncNode := func(name, group, incID, banPrefix string) {
		t.Helper()
		body, mErr := json.Marshal(fleet.SyncRequest{
			Node: fleet.NodeHeartbeat{Name: name, Group: group, IngressPPS: 5000},
			LocalBans: []fleet.SharedBan{
				{Prefix: netip.MustParsePrefix(banPrefix), Direction: protocol.DirectionIngress, Reason: "flood", SourceNode: name, ExpiresAt: fc.Now().Add(60_000_000_000)},
			},
			RecentIncidents: []fleet.SharedIncident{
				{ID: incID, NodeName: name, Detector: "net_syn_flood", Severity: "critical", Summary: "attack", StartedAt: fc.Now()},
			},
		})
		if mErr != nil {
			t.Fatalf("marshal sync %s: %v", name, mErr)
		}
		req := mustReq(ctx, t, http.MethodPost, srv.URL+"/api/v1/sync", "root-token", bytes.NewReader(body))
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("sync %s failed: err=%v status=%v", name, doErr, resp)
		}
		_ = resp.Body.Close()
	}
	syncNode("thor", "BG-Sofia", "inc-thor", "198.51.100.10/32")
	syncNode("odin", "DE-Falkenstein", "inc-odin", "198.51.100.20/32")

	// Upload one PCAP per node.
	uploadPCAP := func(node, fname string) string {
		t.Helper()
		req := mustReq(ctx, t, http.MethodPost, srv.URL+"/api/v1/pcaps/upload", "root-token", bytes.NewReader([]byte{0xd4, 0xc3, 0xb2, 0xa1}))
		req.Header.Set("X-Adarga-Node", node)
		req.Header.Set("X-Adarga-Filename", fname)
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("upload pcap %s: err=%v", node, doErr)
		}
		var meta fleet.PCAPMeta
		if decErr := json.NewDecoder(resp.Body).Decode(&meta); decErr != nil {
			t.Fatalf("decode pcap meta: %v", decErr)
		}
		_ = resp.Body.Close()
		return meta.ID
	}
	thorPCAP := uploadPCAP("thor", "thor.pcap")
	odinPCAP := uploadPCAP("odin", "odin.pcap")

	// Tenant BG-Sofia viewer sees ONLY thor's node, ban, incident, and PCAP.
	bgReq := mustReq(ctx, t, http.MethodGet, srv.URL+"/api/v1/snapshot", "tok-bg", http.NoBody)
	bgResp, err := http.DefaultClient.Do(bgReq)
	if err != nil || bgResp.StatusCode != http.StatusOK {
		t.Fatalf("tenant snapshot failed: err=%v", err)
	}
	var bgSnap fleet.Snapshot
	if decErr := json.NewDecoder(bgResp.Body).Decode(&bgSnap); decErr != nil {
		t.Fatalf("decode tenant snapshot: %v", decErr)
	}
	_ = bgResp.Body.Close()

	if bgSnap.Role != "viewer" || bgSnap.Actor != "client-bg" || bgSnap.ScopeGroup != "BG-Sofia" {
		t.Fatalf("unexpected tenant identity: role=%q actor=%q scope=%q", bgSnap.Role, bgSnap.Actor, bgSnap.ScopeGroup)
	}
	if len(bgSnap.Nodes) != 1 || bgSnap.Nodes[0].Name != "thor" {
		t.Fatalf("expected only node thor, got %+v", bgSnap.Nodes)
	}
	if len(bgSnap.Bans) != 1 || bgSnap.Bans[0].SourceNode != "thor" {
		t.Fatalf("expected only thor ban, got %+v", bgSnap.Bans)
	}
	if len(bgSnap.Incidents) != 1 || bgSnap.Incidents[0].NodeName != "thor" {
		t.Fatalf("expected only thor incident, got %+v", bgSnap.Incidents)
	}
	if len(bgSnap.PCAPs) != 1 || bgSnap.PCAPs[0].NodeName != "thor" {
		t.Fatalf("expected only thor pcap, got %+v", bgSnap.PCAPs)
	}

	// Tenant BG-Sofia can download thor's PCAP (200), but is forbidden from odin's PCAP (403) and mutations (403).
	okDL, err := http.DefaultClient.Do(mustReq(ctx, t, http.MethodGet, srv.URL+"/api/v1/pcaps/"+thorPCAP, "tok-bg", http.NoBody))
	if err != nil || okDL.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 downloading own-group pcap, got err=%v status=%v", err, okDL)
	}
	_ = okDL.Body.Close()

	denyDL, err := http.DefaultClient.Do(mustReq(ctx, t, http.MethodGet, srv.URL+"/api/v1/pcaps/"+odinPCAP, "tok-bg", http.NoBody))
	if err != nil || denyDL.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 downloading cross-tenant pcap, got err=%v status=%v", err, denyDL)
	}
	_ = denyDL.Body.Close()

	denyMut, err := http.DefaultClient.Do(mustReq(ctx, t, http.MethodPost, srv.URL+"/api/v1/nodes/all/command", "tok-bg", strings.NewReader(`{"action":"observe_on"}`)))
	if err != nil || denyMut.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on tenant viewer mutation, got err=%v status=%v", err, denyMut)
	}
	_ = denyMut.Body.Close()
}
