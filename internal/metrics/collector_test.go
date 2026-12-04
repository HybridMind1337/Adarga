package metrics_test

import (
	"context"
	"math"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

type fakeCaptureSource struct {
	mu       sync.Mutex
	counters []capture.PortCounters
	talkers  []capture.TalkerStats
}

func (f *fakeCaptureSource) Mode() capture.Mode             { return capture.ModeXDPGeneric }
func (f *fakeCaptureSource) EgressMode() capture.EgressMode { return capture.EgressModeTCX }
func (f *fakeCaptureSource) Samples(_ context.Context, _ chan<- capture.PacketSample) error {
	return nil
}

func (f *fakeCaptureSource) ApplyXDPFilter(_ context.Context, _ capture.XDPFilter) error { return nil }

func (f *fakeCaptureSource) RemoveXDPFilter(_ context.Context, _ string) error { return nil }

func (f *fakeCaptureSource) RawRingSnapshot(_ time.Duration) ([]capture.RawPacket, error) {
	return nil, nil
}
func (f *fakeCaptureSource) Stats() capture.Stats { return capture.Stats{} }
func (f *fakeCaptureSource) Close() error         { return nil }

func (f *fakeCaptureSource) Counters(_ context.Context) ([]capture.PortCounters, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]capture.PortCounters(nil), f.counters...), nil
}

func (f *fakeCaptureSource) TopTalkers(_ context.Context, _ int) ([]capture.TalkerStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]capture.TalkerStats(nil), f.talkers...), nil
}

func (f *fakeCaptureSource) set(counters []capture.PortCounters, talkers []capture.TalkerStats) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counters = counters
	f.talkers = talkers
}

func TestCollectorRollingWindowsAndCounterReset(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clk := clock.NewManual(time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC), 1000)
	src := &fakeCaptureSource{}

	col, err := metrics.NewCollector(src, clk)
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}

	// Initial poll seeds cumulative baseline.
	src.set(
		[]capture.PortCounters{
			{DstPort: 27015, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress, Packets: 100, Bytes: 10000},
			{DstPort: 443, Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress, Packets: 50, Bytes: 5000, SYNPackets: 10},
			{DstPort: 53, Transport: protocol.TransportUDP, Direction: protocol.DirectionEgress, Packets: 20, Bytes: 2000},
		},
		[]capture.TalkerStats{
			{SrcIP: netip.MustParseAddr("198.51.100.10"), DstPort: 27015, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress, Packets: 100, Bytes: 10000},
		},
	)
	if _, pollErr := col.Poll(ctx); pollErr != nil {
		t.Fatalf("seed Poll: %v", pollErr)
	}

	// Tick +1s: +200 UDP ingress pkts, +30 TCP SYNs, +40 egress pkts.
	clk.Advance(time.Second)
	src.set(
		[]capture.PortCounters{
			{DstPort: 27015, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress, Packets: 300, Bytes: 30000},
			{DstPort: 443, Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress, Packets: 100, Bytes: 10000, SYNPackets: 40},
			{DstPort: 53, Transport: protocol.TransportUDP, Direction: protocol.DirectionEgress, Packets: 60, Bytes: 6000},
		},
		[]capture.TalkerStats{
			{SrcIP: netip.MustParseAddr("198.51.100.10"), DstPort: 27015, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress, Packets: 300, Bytes: 30000},
		},
	)
	snap1, err := col.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll +1s: %v", err)
	}

	assertNear(t, "IngressPPS", snap1.IngressPPS, 250)
	assertNear(t, "UDPPPS", snap1.UDPPPS, 200)
	assertNear(t, "SYNPPS", snap1.SYNPPS, 30)
	assertNear(t, "EgressPPS", snap1.EgressPPS, 40)
	assertNear(t, "MetricBPS", snap1.MetricValue(metrics.MetricBPS), 25000*8)
	if len(snap1.TopTalkers) != 1 || snap1.TopTalkers[0].Packets != 200 {
		t.Fatalf("delta TopTalkers = %+v, want 200 delta packets", snap1.TopTalkers)
	}

	// Tick +1s with counter reset (cur < prev -> treated cleanly as delta=cur=50, never underflows!).
	clk.Advance(time.Second)
	src.set(
		[]capture.PortCounters{
			{DstPort: 27015, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress, Packets: 50, Bytes: 5000},
		},
		nil,
	)
	snap2, err := col.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll +2s reset: %v", err)
	}
	assertNear(t, "IngressPPS after reset", snap2.IngressPPS, 50)

	// 10s rolling window averages both 1s buckets: (250 + 50) / 2s = 150 pps.
	snap10 := col.Snapshot(10 * time.Second)
	assertNear(t, "10s rolling IngressPPS", snap10.IngressPPS, 150)
}

func assertNear(t *testing.T, name string, got, want float64) {
	t.Helper()
	const tol = 0.01
	if math.Abs(got-want) > tol {
		t.Fatalf("%s = %.4f, want %.4f (+/- %.4f)", name, got, want, tol)
	}
}
