package metrics

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/kit/ringbuf"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	defaultHistoryTicks = 60
	bitsPerByte         = 8.0
)

// PortKey identifies a port/transport/direction counter bucket.
type PortKey struct {
	DstPort   uint16
	Transport protocol.Transport
	Direction protocol.Direction
}

// PortRate holds per-second packet/byte rates for one PortKey over a Snapshot window.
type PortRate struct {
	Key        PortKey
	PPS        float64
	BytesPerS  float64
	BitsPerS   float64
	SYNPPS     float64
	ACKPPS     float64
	RSTPPS     float64
	DroppedPPS float64
}

// Snapshot is an immutable point-in-time traffic rate summary over Window.
type Snapshot struct {
	Timestamp  time.Time
	Window     time.Duration
	IngressPPS float64
	IngressBPS float64 // bits per second
	EgressPPS  float64
	EgressBPS  float64 // bits per second
	SYNPPS     float64
	UDPPPS     float64
	ICMPPPS    float64
	DroppedPPS float64
	Ports      []PortRate
	TopTalkers []capture.TalkerStats
}

// MetricValue returns the host-wide ingress scalar value for id.
func (s Snapshot) MetricValue(id MetricID) float64 {
	switch id {
	case MetricPPS:
		return s.IngressPPS
	case MetricBPS:
		return s.IngressBPS
	case MetricSYNPPS:
		return s.SYNPPS
	case MetricUDPPPS:
		return s.UDPPPS
	case MetricICMPPPS:
		return s.ICMPPPS
	default:
		return 0
	}
}

type talkerKey struct {
	ip        netip.Addr
	dstPort   uint16
	transport protocol.Transport
	direction protocol.Direction
}

type counterDelta struct {
	packets uint64
	bytes   uint64
	syn     uint64
	ack     uint64
	rst     uint64
	dropped uint64
}

type tickBucket struct {
	at       time.Time
	duration time.Duration
	ports    map[PortKey]counterDelta
}

// Collector polls a capture.Source, computes wrap-safe deltas from cumulative
// kernel counters, and serves rolling 1s / 10s / 60s traffic rate Snapshots.
type Collector struct {
	src        capture.Source
	clk        clock.Clock
	maxTalkers int

	mu          sync.Mutex
	initialized bool
	lastPollAt  time.Time
	prevPorts   map[PortKey]capture.PortCounters
	prevTalkers map[talkerKey]capture.TalkerStats
	history     *ringbuf.Ring[tickBucket]
	lastTalkers []capture.TalkerStats
}

// NewCollector builds a rolling Collector backed by src and clk.
func NewCollector(src capture.Source, clk clock.Clock) (*Collector, error) {
	if clk == nil {
		clk = clock.NewReal()
	}
	hist, err := ringbuf.New[tickBucket](defaultHistoryTicks)
	if err != nil {
		return nil, fmt.Errorf("create metrics history ring: %w", err)
	}
	return &Collector{
		src:         src,
		clk:         clk,
		maxTalkers:  defaults.MaxFindingSources * 2,
		prevPorts:   make(map[PortKey]capture.PortCounters),
		prevTalkers: make(map[talkerKey]capture.TalkerStats),
		history:     hist,
	}, nil
}

// Poll reads cumulative counters and top talkers from capture.Source, records
// one delta bucket, and returns the latest single-interval Snapshot.
func (c *Collector) Poll(ctx context.Context) (Snapshot, error) {
	now := c.clk.Now().UTC()
	rawPorts, err := c.src.Counters(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("poll capture counters: %w", err)
	}
	rawTalkers, err := c.src.TopTalkers(ctx, c.maxTalkers)
	if err != nil {
		return Snapshot{}, fmt.Errorf("poll capture top talkers: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.initialized {
		c.seedBaselineLocked(now, rawPorts, rawTalkers)
		return Snapshot{Timestamp: now}, nil
	}

	elapsed := now.Sub(c.lastPollAt)
	if elapsed <= 0 {
		elapsed = time.Second
	}
	c.lastPollAt = now

	bucket := c.computePortDeltasLocked(now, elapsed, rawPorts)
	c.history.Push(bucket)
	c.lastTalkers = c.computeTalkerDeltasLocked(rawTalkers)

	return c.buildSnapshotLocked(now, elapsed), nil
}

// Snapshot aggregates rolling traffic rates across all buckets within window
// (e.g. 1s, 10s, 60s). Thread-safe for concurrent readers.
func (c *Collector) Snapshot(window time.Duration) Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.lastPollAt
	if now.IsZero() {
		now = c.clk.Now().UTC()
	}
	return c.buildSnapshotLocked(now, window)
}

func (c *Collector) seedBaselineLocked(now time.Time, ports []capture.PortCounters, talkers []capture.TalkerStats) {
	c.initialized = true
	c.lastPollAt = now
	for _, p := range ports {
		pk := PortKey{DstPort: p.DstPort, Transport: p.Transport, Direction: p.Direction}
		c.prevPorts[pk] = p
	}
	for _, t := range talkers {
		tk := talkerKey{ip: t.SrcIP, dstPort: t.DstPort, transport: t.Transport, direction: t.Direction}
		c.prevTalkers[tk] = t
	}
}

func (c *Collector) computePortDeltasLocked(now time.Time, elapsed time.Duration, cur []capture.PortCounters) tickBucket {
	deltas := make(map[PortKey]counterDelta, len(cur))
	for _, p := range cur {
		pk := PortKey{DstPort: p.DstPort, Transport: p.Transport, Direction: p.Direction}
		prev := c.prevPorts[pk]
		c.prevPorts[pk] = p

		d := counterDelta{
			packets: safeDelta(p.Packets, prev.Packets),
			bytes:   safeDelta(p.Bytes, prev.Bytes),
			syn:     safeDelta(p.SYNPackets, prev.SYNPackets),
			ack:     safeDelta(p.ACKPackets, prev.ACKPackets),
			rst:     safeDelta(p.RSTPackets, prev.RSTPackets),
			dropped: safeDelta(p.Dropped, prev.Dropped),
		}
		if d.packets > 0 || d.bytes > 0 || d.dropped > 0 {
			deltas[pk] = d
		}
	}
	return tickBucket{at: now, duration: elapsed, ports: deltas}
}

func (c *Collector) computeTalkerDeltasLocked(cur []capture.TalkerStats) []capture.TalkerStats {
	nextPrev := make(map[talkerKey]capture.TalkerStats, len(cur))
	out := make([]capture.TalkerStats, 0, len(cur))
	for _, t := range cur {
		tk := talkerKey{ip: t.SrcIP, dstPort: t.DstPort, transport: t.Transport, direction: t.Direction}
		prev := c.prevTalkers[tk]
		nextPrev[tk] = t

		dp := safeDelta(t.Packets, prev.Packets)
		if dp == 0 {
			continue
		}
		out = append(out, capture.TalkerStats{
			SrcIP:      t.SrcIP,
			DstPort:    t.DstPort,
			Transport:  t.Transport,
			Direction:  t.Direction,
			Packets:    dp,
			Bytes:      safeDelta(t.Bytes, prev.Bytes),
			SYNPackets: safeDelta(t.SYNPackets, prev.SYNPackets),
		})
	}
	c.prevTalkers = nextPrev

	slices.SortFunc(out, func(a, b capture.TalkerStats) int {
		if a.Packets != b.Packets {
			if a.Packets > b.Packets {
				return -1
			}
			return 1
		}
		return a.SrcIP.Compare(b.SrcIP)
	})
	return out
}

func (c *Collector) buildSnapshotLocked(now time.Time, window time.Duration) Snapshot {
	if window <= 0 {
		window = time.Second
	}
	cutoff := now.Add(-window)
	buckets := c.history.Snapshot()

	agg := make(map[PortKey]counterDelta)
	var covered time.Duration
	for _, b := range buckets {
		if !b.at.After(cutoff) {
			continue
		}
		covered += b.duration
		for pk, d := range b.ports {
			cur := agg[pk]
			cur.packets += d.packets
			cur.bytes += d.bytes
			cur.syn += d.syn
			cur.ack += d.ack
			cur.rst += d.rst
			cur.dropped += d.dropped
			agg[pk] = cur
		}
	}

	secs := covered.Seconds()
	if secs <= 0 {
		secs = window.Seconds()
	}

	snap := Snapshot{
		Timestamp:  now,
		Window:     window,
		Ports:      make([]PortRate, 0, len(agg)),
		TopTalkers: append([]capture.TalkerStats(nil), c.lastTalkers...),
	}
	for pk, d := range agg {
		pr := PortRate{
			Key:        pk,
			PPS:        float64(d.packets) / secs,
			BytesPerS:  float64(d.bytes) / secs,
			BitsPerS:   (float64(d.bytes) * bitsPerByte) / secs,
			SYNPPS:     float64(d.syn) / secs,
			ACKPPS:     float64(d.ack) / secs,
			RSTPPS:     float64(d.rst) / secs,
			DroppedPPS: float64(d.dropped) / secs,
		}
		snap.Ports = append(snap.Ports, pr)
		accumulateSnapshotTotals(&snap, pr)
	}

	sortPortRates(snap.Ports)
	return snap
}

func sortPortRates(ports []PortRate) {
	slices.SortFunc(ports, func(a, b PortRate) int {
		if a.Key.Direction != b.Key.Direction {
			return int(a.Key.Direction) - int(b.Key.Direction)
		}
		if a.Key.Transport != b.Key.Transport {
			return int(a.Key.Transport) - int(b.Key.Transport)
		}
		return int(a.Key.DstPort) - int(b.Key.DstPort)
	})
}

func accumulateSnapshotTotals(snap *Snapshot, pr PortRate) {
	if pr.Key.Direction == protocol.DirectionEgress {
		snap.EgressPPS += pr.PPS
		snap.EgressBPS += pr.BitsPerS
		return
	}
	snap.IngressPPS += pr.PPS
	snap.IngressBPS += pr.BitsPerS
	snap.SYNPPS += pr.SYNPPS
	snap.DroppedPPS += pr.DroppedPPS
	switch pr.Key.Transport {
	case protocol.TransportUDP:
		snap.UDPPPS += pr.PPS
	case protocol.TransportICMP:
		snap.ICMPPPS += pr.PPS
	case protocol.TransportTCP, protocol.TransportAny:
		// Already included in IngressPPS and SYNPPS.
	}
}

func safeDelta(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	// Counter reset (e.g. map eviction or interface bounce).
	return cur
}
