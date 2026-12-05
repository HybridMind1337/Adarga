package app

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/config"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
)

func TestAppV27CachedWorkloadsAndIncidentForensics(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.StorePath = filepath.Join(tmp, "adarga.db")
	cfg.SocketPath = filepath.Join(tmp, "adarga.sock")
	cfg.ForensicsDir = filepath.Join(tmp, "pcaps")
	cfg.ProtectedPorts = []uint16{27015}
	cfg.ObserveOnly = true

	fakeDisc := &staticDiscoverer{
		inv: discovery.Inventory{
			System: discovery.SystemInfo{Hostname: "thor-test"},
			Services: []discovery.ServiceInfo{
				{ID: "cs16", Port: 27015, Transport: protocol.TransportUDP, Protocol: protocol.ProtocolGoldSrc, Confirmed: true},
			},
		},
	}

	a, err := New(ctx, Options{
		Version:    "v2.7.0",
		Config:     cfg,
		Discoverer: fakeDisc,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	defer func() { _ = a.st.Close() }()

	if a.workloadProf.TotalGameServers != 1 {
		t.Fatalf("expected cached workloadProf.TotalGameServers == 1, got %d", a.workloadProf.TotalGameServers)
	}
	if _, ok := a.manualPorts[27015]; !ok {
		t.Fatal("expected manual protected port 27015 cached at startup")
	}

	now := time.Now().UTC()
	finding := detect.Finding{
		Detector:  "net_game_query",
		Category:  detect.CategoryGameQuery,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources:   []netip.Addr{netip.MustParseAddr("198.51.100.99")},
		Evidence: detect.Evidence{
			Observed:   5000,
			Confidence: 1.0,
			Summary:    "A2S query flood",
		},
		Timestamp: now,
	}
	decs := []respond.Decision{{
		ID:         "dec-1",
		IncidentID: "inc-v27-1",
		Level:      respond.LevelTempBan,
		Detector:   "net_game_query",
		Actions:    []respond.ActionKind{respond.ActionTempBan},
		Target:     "198.51.100.99/32",
		Evidence:   finding.Evidence,
		ExpiresAt:  now.Add(15 * time.Minute),
		Timestamp:  now,
	}}

	a.emitMitigationAlertsAndForensics(ctx, []detect.Finding{finding}, decs, metrics.Snapshot{IngressPPS: 5000}, now)

	recs, err := a.incRepo.List(ctx, 10)
	if err != nil {
		t.Fatalf("incRepo.List: %v", err)
	}
	if len(recs) != 1 || recs[0].Incident.ID != "inc-v27-1" {
		t.Fatalf("expected 1 persisted forensic incident record inc-v27-1, got %+v", recs)
	}
}

type staticDiscoverer struct {
	inv discovery.Inventory
}

func (s *staticDiscoverer) Snapshot(_ context.Context) (discovery.Inventory, error) {
	return s.inv, nil
}

func (s *staticDiscoverer) Watch(_ context.Context, _ chan<- discovery.InventoryDelta) error {
	return nil
}
