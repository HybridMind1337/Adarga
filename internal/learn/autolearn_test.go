package learn_test

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/learn"
	"github.com/hybridmind1337/adarga/internal/store"
)

func TestPortWarmupIsolatesNewPortsOnly(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 23, 0, 0, 0, time.UTC)
	w := learn.NewPortWarmupTracker(15 * time.Minute)
	w.MarkNewPorts([]uint16{28015}, now)

	if !w.IsWarmingUp(28015, now.Add(5*time.Minute)) {
		t.Fatal("new Rust port 28015 should be warming up at +5m")
	}
	if w.IsWarmingUp(27015, now.Add(5*time.Minute)) {
		t.Fatal("existing CS 1.6 port 27015 must NOT be affected by new port warm-up")
	}
	if w.IsWarmingUp(28015, now.Add(16*time.Minute)) {
		t.Fatal("port 28015 warm-up must expire automatically after 15m")
	}
}

func TestOutboundPeerTrustSkipsFloodTargetsAndExpires(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 23, 0, 0, 0, time.UTC)
	trust := learn.NewOutboundPeerTrust(10 * time.Minute)
	steamMaster := netip.MustParseAddr("208.64.200.52")
	floodVictim := netip.MustParseAddr("198.51.100.77")

	trust.ObserveCleanEgress(steamMaster, 2, now)
	if trust.IsTrusted(steamMaster, now) {
		t.Fatal("2 packets should not yet meet OutboundPeerMinPackets")
	}
	trust.ObserveCleanEgress(steamMaster, 3, now.Add(time.Second))
	if !trust.IsTrusted(steamMaster, now.Add(2*time.Second)) {
		t.Fatal("clean outbound peer Steam Master should be trusted after >=3 packets")
	}
	if trust.IsTrusted(steamMaster, now.Add(11*time.Minute)) {
		t.Fatal("outbound peer trust must expire after TTL")
	}

	// Outbound flood target (> OutboundPeerMaxCleanPPS) must NEVER be trusted.
	trust.ObserveCleanEgress(floodVictim, defaults.OutboundPeerMaxCleanPPS+50, now)
	if trust.IsTrusted(floodVictim, now) {
		t.Fatal("high-rate outbound flood target must never be trusted")
	}
}

func TestFeedbackAutoTunerScalesBoundedAndPersists(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "learn.db"), store.Options{})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 5, 23, 0, 0, 0, time.UTC)
	tuner := learn.NewFeedbackAutoTuner(ctx, st)

	if sc := tuner.Scale("udp:27015", "net_udp_flood"); sc != 1.0 {
		t.Fatalf("expected default scale 1.0, got %v", sc)
	}
	s1 := tuner.RecordFalsePositive(ctx, "udp:27015", "net_udp_flood", now)
	if s1 != 1.25 {
		t.Fatalf("expected scale 1.25 after 1st FP, got %v", s1)
	}
	// Other ports/detectors MUST stay untouched at 1.0!
	if other := tuner.Scale("udp:28015", "net_udp_flood"); other != 1.0 {
		t.Fatalf("other port must stay unaffected (1.0), got %v", other)
	}

	// Repeated FPs saturate cleanly at AutoTuneMaxScale (2.0), never disabling detection.
	for range 10 {
		tuner.RecordFalsePositive(ctx, "udp:27015", "net_udp_flood", now)
	}
	if maxed := tuner.Scale("udp:27015", "net_udp_flood"); maxed != defaults.AutoTuneMaxScale {
		t.Fatalf("expected capped scale %v, got %v", defaults.AutoTuneMaxScale, maxed)
	}

	// Reload from bbolt -> persisted self-healing adjustments survive restart!
	tuner2 := learn.NewFeedbackAutoTuner(ctx, st)
	if reloaded := tuner2.Scale("udp:27015", "net_udp_flood"); reloaded != defaults.AutoTuneMaxScale {
		t.Fatalf("expected persisted scale %v after reload, got %v", defaults.AutoTuneMaxScale, reloaded)
	}
}
