package capture

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
	"github.com/hybridmind1337/adarga/internal/kit/ratelimit"
	"github.com/hybridmind1337/adarga/internal/kit/ringbuf"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	maxAggPortCounters = 4096
	tcpFlagSYN         = 0x02
	tcpFlagRST         = 0x04
	tcpFlagACK         = 0x10
)

type aggPortKey struct {
	dstPort   uint16
	transport protocol.Transport
	direction protocol.Direction
}

type aggTalkerKey struct {
	ip        netip.Addr
	dstPort   uint16
	transport protocol.Transport
	direction protocol.Direction
}

// packetAggregator mirrors bpf/adarga_xdp.c + bpf/adarga_tc_egress.c in pure Go
// for the AF_PACKET TPACKET_V3 fallback: bounded port counters, bounded LRU top
// talkers, bounded forensic raw packet ring, and rate-capped adaptive sampling.
type packetAggregator struct {
	mu            sync.Mutex
	clk           clock.Clock
	ports         map[aggPortKey]*PortCounters
	talkers       lru.Store[aggTalkerKey, TalkerStats]
	rawRing       *ringbuf.Ring[RawPacket]
	sampleLimiter *ratelimit.Limiter
	sampleEvery   uint32
	seen          uint64
}

func newPacketAggregator(clk clock.Clock, sampleEvery, maxPerSec uint32) (*packetAggregator, error) {
	if clk == nil {
		clk = clock.NewReal()
	}
	if sampleEvery == 0 {
		sampleEvery = 1
	}
	if maxPerSec == 0 {
		maxPerSec = defaults.SampleRateLimitPerSec
	}

	talkers, err := lru.New[aggTalkerKey, TalkerStats](defaults.MaxTalkersEntries, nil)
	if err != nil {
		return nil, fmt.Errorf("create fallback talkers LRU: %w", err)
	}
	rawRing, err := ringbuf.New[RawPacket](defaults.RawPacketRingCapacity)
	if err != nil {
		return nil, fmt.Errorf("create fallback raw packet ring: %w", err)
	}
	limiter, err := ratelimit.New(float64(maxPerSec), int(maxPerSec))
	if err != nil {
		return nil, fmt.Errorf("create sample rate limiter: %w", err)
	}

	return &packetAggregator{
		clk:           clk,
		ports:         make(map[aggPortKey]*PortCounters, 64), //nolint:mnd // Initial port map capacity.
		talkers:       talkers,
		rawRing:       rawRing,
		sampleLimiter: limiter,
		sampleEvery:   sampleEvery,
	}, nil
}

// IngestFrame parses a raw Ethernet frame, updates bounded counters/LRU/raw ring,
// and returns (sample, true) when adaptive sampling + rate cap permit emission.
func (a *packetAggregator) IngestFrame(frame []byte, at time.Time, dir protocol.Direction) (PacketSample, bool) {
	pkt, ok := ParseFrame(frame, at, dir)
	if !ok {
		return PacketSample{}, false
	}

	isPureSYN := (pkt.TCPFlags&tcpFlagSYN) != 0 && (pkt.TCPFlags&tcpFlagACK) == 0
	isACK := (pkt.TCPFlags & tcpFlagACK) != 0
	isRST := (pkt.TCPFlags & tcpFlagRST) != 0

	a.mu.Lock()
	pk := aggPortKey{dstPort: pkt.DstPort, transport: pkt.Transport, direction: dir}
	pc, exists := a.ports[pk]
	if !exists && len(a.ports) < maxAggPortCounters {
		pc = &PortCounters{DstPort: pkt.DstPort, Transport: pkt.Transport, Direction: dir}
		a.ports[pk] = pc
	}
	if pc != nil {
		pc.Packets++
		pc.Bytes += uint64(pkt.Length)
		if isPureSYN {
			pc.SYNPackets++
		}
		if isACK {
			pc.ACKPackets++
		}
		if isRST {
			pc.RSTPackets++
		}
	}

	talkerIP := pkt.SrcIP
	if dir == protocol.DirectionEgress {
		talkerIP = pkt.DstIP
	}
	tk := aggTalkerKey{ip: talkerIP, dstPort: pkt.DstPort, transport: pkt.Transport, direction: dir}
	a.talkers.Update(tk, func(cur TalkerStats, found bool) TalkerStats {
		if !found {
			cur = TalkerStats{SrcIP: talkerIP, DstPort: pkt.DstPort, Transport: pkt.Transport, Direction: dir}
		}
		cur.Packets++
		cur.Bytes += uint64(pkt.Length)
		if isPureSYN {
			cur.SYNPackets++
		}
		return cur
	})

	rawCopy := make([]byte, len(frame))
	copy(rawCopy, frame)
	a.rawRing.Push(RawPacket{Timestamp: at, Data: rawCopy})

	a.seen++
	emit := (a.seen%uint64(a.sampleEvery)) == 0 && a.sampleLimiter.AllowN(at, 1)
	a.mu.Unlock()

	return pkt, emit
}

func (a *packetAggregator) Counters() []PortCounters {
	a.mu.Lock()
	out := make([]PortCounters, 0, len(a.ports))
	for _, pc := range a.ports {
		out = append(out, *pc)
	}
	a.mu.Unlock()
	return out
}

func (a *packetAggregator) TopTalkers(limit int) []TalkerStats {
	a.mu.Lock()
	out := make([]TalkerStats, 0, a.talkers.Len())
	a.talkers.Range(func(_ aggTalkerKey, v TalkerStats) bool {
		out = append(out, v)
		return true
	})
	a.mu.Unlock()

	slices.SortFunc(out, func(x, y TalkerStats) int {
		if x.Packets != y.Packets {
			if x.Packets > y.Packets {
				return -1
			}
			return 1
		}
		return x.SrcIP.Compare(y.SrcIP)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (a *packetAggregator) RawRingSnapshot(window time.Duration) []RawPacket {
	cutoff := a.clk.Now().UTC().Add(-window)
	a.mu.Lock()
	all := a.rawRing.Snapshot()
	a.mu.Unlock()

	out := make([]RawPacket, 0, len(all))
	for _, p := range all {
		if window <= 0 || !p.Timestamp.Before(cutoff) {
			out = append(out, p)
		}
	}
	return out
}
