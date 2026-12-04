package forensics_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/forensics"
	"github.com/hybridmind1337/adarga/internal/incident"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
)

func TestPCAPDumpWindowCapDiskRotationAndIncidentRepo(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "pcaps")
	rec := forensics.NewRecorder(forensics.Options{
		OutputDir:       dir,
		RingCapacity:    32,
		MaxDiskBytes:    600, // small cap to prove oldest .pcap rotation
		CaptureDuration: 5 * time.Second,
	})

	t0 := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	// Push 3 packets: 2 inside 5s window, 1 outside 5s window (must be excluded).
	rec.Push(capture.RawPacket{Timestamp: t0, Data: make([]byte, 128)})
	rec.Push(capture.RawPacket{Timestamp: t0.Add(2 * time.Second), Data: make([]byte, 128)})
	rec.Push(capture.RawPacket{Timestamp: t0.Add(10 * time.Second), Data: make([]byte, 128)})

	firstPath, count, err := rec.DumpIncident(ctx, "inc-001", nil)
	if err != nil {
		t.Fatalf("DumpIncident #1 failed: %v", err)
	}
	if count != 2 {
		t.Fatalf("captured packet count = %d, want 2 (respecting 5s opening window)", count)
	}

	raw, err := os.ReadFile(firstPath)
	if err != nil {
		t.Fatalf("read pcap: %v", err)
	}
	if len(raw) < 24 || binary.LittleEndian.Uint32(raw[:4]) != 0xa1b2c3d4 {
		t.Fatalf("invalid libpcap global magic in %q (len=%d)", firstPath, len(raw))
	}

	// Write two more captures exceeding 600 bytes total -> oldest capture must be rotated out.
	time.Sleep(15 * time.Millisecond)
	if _, _, err2 := rec.DumpIncident(ctx, "inc-002", nil); err2 != nil {
		t.Fatalf("DumpIncident #2 failed: %v", err2)
	}
	time.Sleep(15 * time.Millisecond)
	thirdPath, _, err3 := rec.DumpIncident(ctx, "inc-003", nil)
	if err3 != nil {
		t.Fatalf("DumpIncident #3 failed: %v", err3)
	}

	if _, statErr := os.Stat(firstPath); !os.IsNotExist(statErr) {
		t.Fatalf("oldest pcap %q should have been rotated out to enforce MaxDiskBytes", firstPath)
	}
	if _, statErr := os.Stat(thirdPath); statErr != nil {
		t.Fatalf("newest pcap %q must be retained: %v", thirdPath, statErr)
	}

	// Verify IncidentRepository bbolt persistence & newest-first listing.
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
	inc1 := incident.New("inc-old", detect.Finding{
		Detector: "d", Category: detect.CategoryUDPFlood, Severity: detect.SeverityWarning,
		Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress,
		Evidence: detect.Evidence{Summary: "old"},
	}, t0, defaults.MaxTimelineEntries)
	inc2 := incident.New("inc-new", detect.Finding{
		Detector: "d", Category: detect.CategorySYNFlood, Severity: detect.SeverityCritical,
		Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress,
		Evidence: detect.Evidence{Summary: "new"},
	}, t0.Add(time.Minute), defaults.MaxTimelineEntries)
	if saveErr := repo.Save(ctx, forensics.Record{Incident: *inc1, PCAPPath: firstPath}); saveErr != nil {
		t.Fatalf("save inc1: %v", saveErr)
	}
	if saveErr := repo.Save(ctx, forensics.Record{Incident: *inc2, PCAPPath: thirdPath}); saveErr != nil {
		t.Fatalf("save inc2: %v", saveErr)
	}
	list, err := repo.List(ctx, 10)
	if err != nil || len(list) != 2 || list[0].Incident.ID != "inc-new" {
		t.Fatalf("List = (%+v, %v), want 2 records newest-first", list, err)
	}
}
