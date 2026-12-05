package fleet_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hybridmind1337/adarga/internal/fleet"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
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
