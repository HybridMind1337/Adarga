// Package capture implements Adarga's kernel-aggregated packet telemetry layer:
// XDP ingress (native -> generic determined once at startup), TC egress
// (TCX on kernels >= 6.6 or clsact qdisc via netlink), and a zero-CGO pure-Go
// AF_PACKET TPACKET_V3 fallback exposing the identical Source interface.
package capture

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	// MaxXDPFilters matches ADARGA_MAX_XDP_FILTERS in bpf/c/adarga_common.h.
	MaxXDPFilters = 16
	// MaxPayloadMatches matches ADARGA_MAX_MATCH_CLAUSES in bpf/adarga_common.h.
	MaxPayloadMatches = 2
	// MaxPayloadMatchLen matches ADARGA_MATCH_MAX_LEN in bpf/adarga_common.h.
	MaxPayloadMatchLen = 16
	// MaxPayloadMatchOffset matches ADARGA_MATCH_MAX_OFFSET in bpf/adarga_common.h.
	MaxPayloadMatchOffset = 128
	// SamplePayloadBytes matches ADARGA_SAMPLE_PAYLOAD in bpf/adarga_common.h.
	SamplePayloadBytes = 64
)

var (
	// ErrInvalidFilter is returned when an XDPFilter violates safety/verifier bounds.
	ErrInvalidFilter = errors.New("capture: invalid XDP filter")
	// ErrNoAvailableSlot is returned when all kernel XDP filter slots are occupied.
	ErrNoAvailableSlot = errors.New("capture: no available XDP filter slot")
	// ErrUnsupportedPlatform is returned when opening live capture on non-Linux OSes.
	ErrUnsupportedPlatform = errors.New("capture: packet capture is supported on Linux only")
)

// Mode identifies the active ingress capture engine.
type Mode uint8

const (
	ModeXDPNative Mode = iota + 1
	ModeXDPGeneric
	ModeAFPacketTPacketV3
)

// String returns the canonical capture mode name.
func (m Mode) String() string {
	switch m {
	case ModeXDPNative:
		return "xdp_native"
	case ModeXDPGeneric:
		return "xdp_generic"
	case ModeAFPacketTPacketV3:
		return "af_packet_tpacket_v3"
	default:
		return fmt.Sprintf("mode(%d)", uint8(m))
	}
}

// EgressMode identifies how outbound counters are collected.
type EgressMode uint8

const (
	EgressModeNone EgressMode = iota
	EgressModeTCX
	EgressModeTCClsact
	EgressModeAFPacket
)

// String returns the canonical egress capture mode name.
func (m EgressMode) String() string {
	switch m {
	case EgressModeNone:
		return "none"
	case EgressModeTCX:
		return "tcx"
	case EgressModeTCClsact:
		return "tc_clsact"
	case EgressModeAFPacket:
		return "af_packet"
	default:
		return fmt.Sprintf("egress_mode(%d)", uint8(m))
	}
}

// PortCounters is aggregated per-CPU in XDP/TC (or in-process for AF_PACKET fallback).
type PortCounters struct {
	DstPort    uint16
	Transport  protocol.Transport
	Direction  protocol.Direction
	Packets    uint64
	Bytes      uint64
	SYNPackets uint64
	ACKPackets uint64
	RSTPackets uint64
	Dropped    uint64
}

// TalkerStats comes from a bounded kernel BPF_MAP_TYPE_LRU_HASH (or bounded Go LRU).
type TalkerStats struct {
	SrcIP      netip.Addr
	DstPort    uint16
	Transport  protocol.Transport
	Direction  protocol.Direction
	Packets    uint64
	Bytes      uint64
	SYNPackets uint64
}

// PacketSample is emitted under adaptive sampling with a hard samples/sec cap.
type PacketSample struct {
	Timestamp  time.Time
	SrcIP      netip.Addr
	DstIP      netip.Addr
	SrcPort    uint16
	DstPort    uint16
	Transport  protocol.Transport
	Direction  protocol.Direction
	Length     uint16
	TTL        uint8
	TCPFlags   uint8
	Payload    [SamplePayloadBytes]byte
	PayloadLen uint8
}

// PayloadMatch matches bytes at an arbitrary L4 payload offset using
// (payload[off+i] & mask[i]) == (value[i] & mask[i]).
type PayloadMatch struct {
	Offset uint16
	Length uint8
	Value  [MaxPayloadMatchLen]byte
	Mask   [MaxPayloadMatchLen]byte
}

// XDPFilter is enforced directly in XDP; ExpiresMonoNS uses CLOCK_MONOTONIC
// (bpf_ktime_get_ns) so filters expire fail-open in kernel even if userspace hangs.
type XDPFilter struct {
	ID            string
	DstPort       uint16
	Transport     protocol.Transport
	MinLen        uint16
	MaxLen        uint16
	TTL           uint8
	SrcPortMin    uint16
	SrcPortMax    uint16
	Matches       [MaxPayloadMatches]PayloadMatch
	MatchCount    uint8
	Duration      time.Duration
	ExpiresMonoNS uint64
}

// RawPacket holds a bounded raw frame snapshot for forensic PCAP export (Phase 9).
type RawPacket struct {
	Timestamp time.Time
	Data      []byte
}

// Stats reports operational telemetry for the capture engine itself.
type Stats struct {
	Mode           Mode
	EgressMode     EgressMode
	SamplesEmitted uint64
	SamplesDropped uint64
	ActiveFilters  int
}

// Options configures live capture initialization.
type Options struct {
	Interface       string
	ForceGenericXDP bool
	ForceAFPacket   bool
	SampleEvery     uint32
	MaxSamplesSec   uint32
	Clock           clock.Clock
	Logger          *slog.Logger
}

// Source is the unified contract implemented by XDP+TC and AF_PACKET TPACKET_V3.
type Source interface {
	Mode() Mode
	EgressMode() EgressMode
	Counters(ctx context.Context) ([]PortCounters, error)
	TopTalkers(ctx context.Context, limit int) ([]TalkerStats, error)
	Samples(ctx context.Context, out chan<- PacketSample) error
	ApplyXDPFilter(ctx context.Context, filter XDPFilter) error
	RemoveXDPFilter(ctx context.Context, id string) error
	RawRingSnapshot(window time.Duration) ([]RawPacket, error)
	Stats() Stats
	Close() error
}
