//go:build linux

package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/hybridmind1337/adarga/bpf"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	kbuf "github.com/hybridmind1337/adarga/internal/kit/ringbuf"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

// XDPSource implements Source using kernel-aggregated XDP ingress maps,
// optional TC egress maps (TCX or clsact), and a rate-capped BPF ring buffer.
type XDPSource struct {
	mode    Mode
	egress  *tcEgressAttachment
	objs    bpf.AdargaXDPObjects
	xdpLink link.Link
	reader  *ringbuf.Reader
	clk     clock.Clock
	logger  *slog.Logger

	mu          sync.Mutex
	filterSlots map[string]uint32
	slotExpiry  [MaxXDPFilters]uint64
	rawRing     *kbuf.Ring[RawPacket]

	samplesEmitted atomic.Uint64
	samplesDropped atomic.Uint64
}

// OpenXDP loads and attaches the embedded XDP ingress program (trying native
// driver mode first, then generic mode once at startup) plus TC egress counting.
func OpenXDP(ctx context.Context, opts Options) (*XDPSource, error) {
	if opts.Interface == "" {
		return nil, errors.New("capture: interface name must not be empty")
	}
	iface, err := net.InterfaceByName(opts.Interface)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %q: %w", opts.Interface, err)
	}

	clk := opts.Clock
	if clk == nil {
		clk = clock.NewReal()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	// Best-effort memlock lift for Linux kernels < 5.11.
	_ = rlimit.RemoveMemlock() //nolint:errcheck // Non-fatal on cgroup-accounted kernels >= 5.11.

	var objs bpf.AdargaXDPObjects
	if loadErr := bpf.LoadAdargaXDPObjects(&objs, nil); loadErr != nil {
		return nil, fmt.Errorf("load XDP eBPF objects: %w", loadErr)
	}

	xdpLink, mode, err := attachXDPOnce(iface.Index, objs.AdargaXdpIngress, opts.ForceGenericXDP)
	if err != nil {
		_ = objs.Close()
		return nil, err
	}

	rd, rawRing, err := initXDPSampling(&objs, opts)
	if err != nil {
		_ = xdpLink.Close()
		_ = objs.Close()
		return nil, err
	}

	// Attach TC egress counter (best-effort; never prevents XDP ingress startup).
	egress, egErr := attachTCEgress(iface.Index)
	if egErr != nil {
		logger.WarnContext(ctx, "TC egress eBPF attach unavailable; continuing with ingress-only eBPF", "iface", opts.Interface, "err", egErr)
	}

	return &XDPSource{
		mode:        mode,
		egress:      egress,
		objs:        objs,
		xdpLink:     xdpLink,
		reader:      rd,
		clk:         clk,
		logger:      logger,
		filterSlots: make(map[string]uint32, MaxXDPFilters),
		rawRing:     rawRing,
	}, nil
}

func initXDPSampling(objs *bpf.AdargaXDPObjects, opts Options) (*ringbuf.Reader, *kbuf.Ring[RawPacket], error) {
	sampleEvery := opts.SampleEvery
	if sampleEvery == 0 {
		sampleEvery = 1
	}
	maxPerSec := opts.MaxSamplesSec
	if maxPerSec == 0 {
		maxPerSec = defaults.SampleRateLimitPerSec
	}
	if err := objs.SampleConfig.Put(uint32(0), bpf.AdargaXDPSampleCfg{
		SampleEvery: sampleEvery,
		MaxPerSec:   maxPerSec,
	}); err != nil {
		return nil, nil, fmt.Errorf("configure XDP sample rate: %w", err)
	}

	rd, err := ringbuf.NewReader(objs.SampleRingbuf)
	if err != nil {
		return nil, nil, fmt.Errorf("open XDP sample ringbuf reader: %w", err)
	}
	rawRing, err := kbuf.New[RawPacket](defaults.RawPacketRingCapacity)
	if err != nil {
		_ = rd.Close()
		return nil, nil, fmt.Errorf("create raw packet ring: %w", err)
	}
	return rd, rawRing, nil
}

func (s *XDPSource) Mode() Mode { return s.mode }

func (s *XDPSource) EgressMode() EgressMode {
	if s.egress == nil {
		return EgressModeNone
	}
	return s.egress.mode
}

// Samples reads adaptively sampled packet probes from the kernel BPF ringbuf
// and forwards them to out until ctx is canceled or Close is called.
func (s *XDPSource) Samples(ctx context.Context, out chan<- PacketSample) error {
	go func() {
		<-ctx.Done()
		_ = s.reader.Close()
	}()

	var rec ringbuf.Record
	for {
		if err := s.reader.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			default:
				return fmt.Errorf("read XDP sample ringbuf: %w", err)
			}
		}

		sample, ok := decodeSampleEvent(rec.RawSample, s.clk.Now().UTC())
		if !ok {
			continue
		}
		if sample.PayloadLen > 0 {
			cp := make([]byte, sample.PayloadLen)
			copy(cp, sample.Payload[:sample.PayloadLen])
			s.mu.Lock()
			s.rawRing.Push(RawPacket{Timestamp: sample.Timestamp, Data: cp})
			s.mu.Unlock()
		}

		select {
		case out <- sample:
			s.samplesEmitted.Add(1)
		default:
			s.samplesDropped.Add(1)
		}
	}
}

func (s *XDPSource) RawRingSnapshot(window time.Duration) ([]RawPacket, error) {
	cutoff := s.clk.Now().UTC().Add(-window)
	s.mu.Lock()
	all := s.rawRing.Snapshot()
	s.mu.Unlock()

	out := make([]RawPacket, 0, len(all))
	for _, p := range all {
		if window <= 0 || !p.Timestamp.Before(cutoff) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *XDPSource) Stats() Stats {
	s.mu.Lock()
	active := len(s.filterSlots)
	s.mu.Unlock()

	return Stats{
		Mode:           s.mode,
		EgressMode:     s.EgressMode(),
		SamplesEmitted: s.samplesEmitted.Load(),
		SamplesDropped: s.samplesDropped.Load(),
		ActiveFilters:  active,
	}
}

func (s *XDPSource) Close() error {
	var firstErr error
	if s.reader != nil {
		if err := s.reader.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
			firstErr = err
		}
	}
	if s.xdpLink != nil {
		if err := s.xdpLink.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.egress != nil {
		if err := s.egress.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := s.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func decodeSampleEvent(raw []byte, at time.Time) (PacketSample, bool) {
	var ev bpf.AdargaXDPSampleEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
		return PacketSample{}, false
	}
	srcIP, okSrc := rawIPToAddr(ev.SrcIp, ev.IpVer)
	dstIP, okDst := rawIPToAddr(ev.DstIp, ev.IpVer)
	if !okSrc || !okDst {
		return PacketSample{}, false
	}

	dir := protocol.DirectionIngress
	if ev.Direction == uint8(protocol.DirectionEgress) {
		dir = protocol.DirectionEgress
	}
	pLen := min(ev.PayloadLen, SamplePayloadBytes)
	sample := PacketSample{
		Timestamp:  at,
		SrcIP:      srcIP,
		DstIP:      dstIP,
		SrcPort:    ev.SrcPort,
		DstPort:    ev.DstPort,
		Transport:  ipProtoToTransport(ev.Proto),
		Direction:  dir,
		Length:     ev.PktLen,
		TTL:        ev.Ttl,
		TCPFlags:   ev.TcpFlags,
		PayloadLen: pLen,
	}
	copy(sample.Payload[:], ev.Payload[:pLen])
	return sample, true
}
