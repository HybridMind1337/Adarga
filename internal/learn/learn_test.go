package learn_test

import (
	"context"
	"math"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/learn"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
)

func TestHierarchicalBaselineFallbackAndPersistence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	start := time.Date(2026, 8, 3, 14, 0, 0, 0, time.UTC) // Monday 14:00 UTC
	clk := clock.NewManual(start, 1000)
	dbPath := filepath.Join(t.TempDir(), "adarga.db")

	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng, err := learn.NewEngine(ctx, learn.Options{Store: st, Clock: clk})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	const svc = "udp:27015"

	// 1. Feed 90 clean samples on Monday 14:00 -> Global tier reaches confidence 1.0,
	//    while hourly & weekly remain below threshold -> query returns TierGlobal.
	for i := range defaults.BaselineGlobalMinSamples {
		val := 100.0 + float64(i%5)
		eng.Observe(svc, metrics.MetricUDPPPS, val, start, false)
	}

	bGlobal, ok := eng.Baseline(svc, metrics.MetricUDPPPS, start)
	if !ok || bGlobal.Tier != learn.TierGlobal || bGlobal.Confidence < defaults.BaselineConfidenceReady {
		t.Fatalf("expected ready TierGlobal, got (%+v, %v)", bGlobal, ok)
	}
	if eng.Readiness(svc) < defaults.BaselineConfidenceReady {
		t.Fatalf("expected service Readiness >= %.2f, got %.2f", defaults.BaselineConfidenceReady, eng.Readiness(svc))
	}

	// 2. Feed 800 samples across Tuesday 14:00 (same hour-of-day, different weekday) ->
	//    Hourly slot (hour 14) crosses 70% of 1080 (=756), while Monday weekly slot still has 90 ->
	//    querying Monday 14:00 promotes cleanly to TierHourly!
	tuesday14 := start.Add(24 * time.Hour)
	for i := range 800 {
		val := 102.0 + float64(i%4)
		eng.Observe(svc, metrics.MetricUDPPPS, val, tuesday14, false)
	}
	bHourly, ok := eng.Baseline(svc, metrics.MetricUDPPPS, start)
	if !ok || bHourly.Tier != learn.TierHourly {
		t.Fatalf("expected promotion to TierHourly, got (%+v, %v)", bHourly, ok)
	}

	// 3. Feed 800 more samples on Monday 14:00 -> Monday weekly slot crosses 70% -> TierWeekly!
	for i := range 800 {
		val := 101.0 + float64(i%4)
		eng.Observe(svc, metrics.MetricUDPPPS, val, start, false)
	}
	bWeekly, ok := eng.Baseline(svc, metrics.MetricUDPPPS, start)
	if !ok || bWeekly.Tier != learn.TierWeekly {
		t.Fatalf("expected promotion to TierWeekly, got (%+v, %v)", bWeekly, ok)
	}

	// 4. Save to bbolt and reload into fresh Engine: learned TierWeekly + median survive!
	if saveErr := eng.Save(ctx); saveErr != nil {
		t.Fatalf("Save: %v", saveErr)
	}
	eng2, err := learn.NewEngine(ctx, learn.Options{Store: st, Clock: clk})
	if err != nil {
		t.Fatalf("reload NewEngine: %v", err)
	}
	reloaded, ok := eng2.Baseline(svc, metrics.MetricUDPPPS, start)
	if !ok || reloaded.Tier != learn.TierWeekly || math.Abs(reloaded.Median-bWeekly.Median) > 0.001 {
		t.Fatalf("reloaded baseline mismatch: got %+v, want %+v", reloaded, bWeekly)
	}
}

func TestBaselinePoisoningGuardBlocksAttackSpikeAndSlowRamp(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 8, 3, 14, 0, 0, 0, time.UTC)
	clk := clock.NewManual(now, 1000)

	eng, err := learn.NewEngine(ctx, learn.Options{Clock: clk})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	const svc = "tcp:443"
	for i := range 120 {
		eng.Observe(svc, metrics.MetricPPS, 100.0+float64(i%3), now, false)
	}
	before, _ := eng.Baseline(svc, metrics.MetricPPS, now)

	// Layer 1: underAttack=true MUST freeze baseline completely.
	for range 50 {
		eng.Observe(svc, metrics.MetricPPS, 50000.0, now, true)
	}
	afterAttack, _ := eng.Baseline(svc, metrics.MetricPPS, now)
	if afterAttack.Samples != before.Samples || afterAttack.Median != before.Median {
		t.Fatalf("underAttack polluted baseline: before=%+v after=%+v", before, afterAttack)
	}

	// Layer 2: extreme unflagged outlier spike MUST be rejected.
	for range 50 {
		eng.Observe(svc, metrics.MetricPPS, 25000.0, now, false)
	}
	afterSpike, _ := eng.Baseline(svc, metrics.MetricPPS, now)
	if afterSpike.Samples != before.Samples {
		t.Fatalf("extreme spike was not rejected: before samples=%d after=%d", before.Samples, afterSpike.Samples)
	}

	// Layer 3: slow-ramp poisoning attempt is clamped to max growth per step.
	eng.Observe(svc, metrics.MetricPPS, before.UpperThreshold(0)*0.95, now, false)
	afterRamp, _ := eng.Baseline(svc, metrics.MetricPPS, now)
	if afterRamp.EWMA > before.EWMA*defaults.BaselineMaxGrowthRatioPerStep {
		t.Fatalf("EWMA grew faster than poisoning cap: before=%.2f after=%.2f", before.EWMA, afterRamp.EWMA)
	}
}

func TestHandshakeOnlyReputationGameChallengeAndDecay(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	start := time.Date(2026, 8, 3, 14, 0, 0, 0, time.UTC)
	clk := clock.NewManual(start, 1000)

	eng, err := learn.NewEngine(ctx, learn.Options{Clock: clk})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	spoofIP := netip.MustParseAddr("198.51.100.99")
	playerIP := netip.MustParseAddr("203.0.113.42")

	// ProofNone MUST be unconditionally rejected without allocating reputation state.
	if eng.RecordHandshake(spoofIP, "udp:27015", protocol.ProtocolGoldSrc, start, learn.ProofNone) {
		t.Fatal("ProofNone must never create a reputation entry")
	}
	if _, exists := eng.Reputation(spoofIP); exists {
		t.Fatal("spoofed IP must not exist in reputation LRU")
	}

	// GameChallengeTracker rejects unchallenged or wrong-token packets, accepts echoed challenge.
	tracker, err := learn.NewGameChallengeTracker(eng)
	if err != nil {
		t.Fatalf("NewGameChallengeTracker: %v", err)
	}
	if tracker.VerifyClientEcho(spoofIP, 27015, 0x12345678, start) {
		t.Fatal("unsolicited client echo without server challenge must fail")
	}
	tracker.RecordServerChallenge(playerIP, 27015, 0xCAFEBABE, "udp:27015", protocol.ProtocolGoldSrc, start)
	if tracker.VerifyClientEcho(playerIP, 27015, 0xDEADBEEF, start.Add(time.Second)) {
		t.Fatal("wrong challenge token must fail")
	}
	if !tracker.VerifyClientEcho(playerIP, 27015, 0xCAFEBABE, start.Add(2*time.Second)) {
		t.Fatal("matching challenge token within TTL must succeed")
	}

	// Three more TCP conntrack ASSURED handshakes promote playerIP to ProvenPlayer (trust >= 3.0 even with continuous decay).
	eng.RecordHandshake(playerIP, "tcp:443", protocol.ProtocolHTTPS, start.Add(3*time.Second), learn.ProofTCPConntrackAssured)
	eng.RecordHandshake(playerIP, "tcp:443", protocol.ProtocolHTTPS, start.Add(4*time.Second), learn.ProofTCPConntrackAssured)
	eng.RecordHandshake(playerIP, "tcp:443", protocol.ProtocolHTTPS, start.Add(5*time.Second), learn.ProofTCPConntrackAssured)

	rep, ok := eng.Reputation(playerIP)
	if !ok || !rep.ProvenPlayer || rep.TrustScore < defaults.ReputationProvenPlayerThreshold {
		t.Fatalf("expected ProvenPlayer=true, got (%+v, %v)", rep, ok)
	}

	// Half-life decay after 7 days halves TrustScore.
	clk.Advance(defaults.ReputationDecayHalfLife)
	decayed, _ := eng.Reputation(playerIP)
	if math.Abs(decayed.TrustScore-rep.TrustScore*0.5) > 0.05 {
		t.Fatalf("expected ~50%% decay after half-life, got before=%.2f after=%.2f", rep.TrustScore, decayed.TrustScore)
	}

	// Offense revokes ProvenPlayer immediately.
	eng.RecordOffense(playerIP, clk.Now())
	afterOff, _ := eng.Reputation(playerIP)
	if afterOff.ProvenPlayer || afterOff.OffenseCount != 1 {
		t.Fatalf("expected offense to revoke ProvenPlayer, got %+v", afterOff)
	}
}
