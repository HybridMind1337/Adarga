//go:build linux

package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	tp3BlockSize      = 1 << 16 // 64 KiB per block
	tp3FrameSize      = 2048
	tp3BlockCount     = 16 // 1 MiB total ring buffer
	tp3RetireTovMs    = 50
	tp3PollTimeoutMs  = 100
	tp3HdrStatusOff   = 8
	tp3HdrNumPktsOff  = 12
	tp3HdrFirstPktOff = 16
	tp3PktHdrAligned  = 48
	tp3SllPktTypeOff  = 10
	tp3MacOff         = 24
	tp3SnaplenOff     = 12
)

// AFPacketSource implements Source using a zero-CGO pure-Go AF_PACKET
// TPACKET_V3 mmap ring buffer over golang.org/x/sys/unix.
type AFPacketSource struct {
	fd       int
	ring     []byte
	blockIdx uint32
	agg      *packetAggregator
	clk      clock.Clock

	closeOnce sync.Once
	closed    atomic.Bool

	samplesEmitted atomic.Uint64
	samplesDropped atomic.Uint64
}

// OpenAFPacket opens a pure-Go AF_PACKET TPACKET_V3 ring on opts.Interface.
func OpenAFPacket(_ context.Context, opts Options) (*AFPacketSource, error) {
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
	agg, err := newPacketAggregator(clk, opts.SampleEvery, opts.MaxSamplesSec)
	if err != nil {
		return nil, err
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("open AF_PACKET socket: %w", err)
	}

	if setupErr := setupTPacketV3(fd, iface.Index); setupErr != nil {
		_ = unix.Close(fd)
		return nil, setupErr
	}

	ringSize := tp3BlockSize * tp3BlockCount
	ring, err := unix.Mmap(fd, 0, ringSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("mmap TPACKET_V3 ring: %w", err)
	}

	return &AFPacketSource{
		fd:   fd,
		ring: ring,
		agg:  agg,
		clk:  clk,
	}, nil
}

func setupTPacketV3(fd, ifIndex int) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err != nil {
		return fmt.Errorf("set PACKET_VERSION TPACKET_V3: %w", err)
	}
	req := &unix.TpacketReq3{
		Block_size:     tp3BlockSize,
		Block_nr:       tp3BlockCount,
		Frame_size:     tp3FrameSize,
		Frame_nr:       (tp3BlockSize / tp3FrameSize) * tp3BlockCount,
		Retire_blk_tov: tp3RetireTovMs,
	}
	if err := unix.SetsockoptTpacketReq3(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, req); err != nil {
		return fmt.Errorf("configure PACKET_RX_RING: %w", err)
	}
	sa := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  ifIndex,
	}
	if err := unix.Bind(fd, sa); err != nil {
		return fmt.Errorf("bind AF_PACKET to ifindex %d: %w", ifIndex, err)
	}
	return nil
}

func (s *AFPacketSource) Mode() Mode             { return ModeAFPacketTPacketV3 }
func (s *AFPacketSource) EgressMode() EgressMode { return EgressModeAFPacket }

func (s *AFPacketSource) Counters(_ context.Context) ([]PortCounters, error) {
	return s.agg.Counters(), nil
}

func (s *AFPacketSource) TopTalkers(_ context.Context, limit int) ([]TalkerStats, error) {
	return s.agg.TopTalkers(limit), nil
}

// Samples drives the TPACKET_V3 ring buffer poll loop, aggregating all packets
// in Go and emitting adaptively sampled PacketSamples to out until ctx ends.
func (s *AFPacketSource) Samples(ctx context.Context, out chan<- PacketSample) error {
	fds := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}} //nolint:gosec // Socket fd fits in int32.

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		if s.closed.Load() {
			return nil
		}

		blockOff := int(s.blockIdx) * tp3BlockSize
		block := s.ring[blockOff : blockOff+tp3BlockSize]

		if (loadBlockStatus(block) & unix.TP_STATUS_USER) == 0 {
			_, err := unix.Poll(fds, tp3PollTimeoutMs)
			if err != nil && !errors.Is(err, unix.EINTR) {
				if s.closed.Load() {
					return nil
				}
				select {
				case <-ctx.Done():
					return nil
				default:
					return fmt.Errorf("poll AF_PACKET socket: %w", err)
				}
			}
			continue
		}

		s.processBlock(block, out)
		storeBlockStatus(block, unix.TP_STATUS_KERNEL)
		s.blockIdx = (s.blockIdx + 1) % tp3BlockCount
	}
}

func (s *AFPacketSource) processBlock(block []byte, out chan<- PacketSample) {
	numPkts := binary.LittleEndian.Uint32(block[tp3HdrNumPktsOff : tp3HdrNumPktsOff+4])
	pktOff := int(binary.LittleEndian.Uint32(block[tp3HdrFirstPktOff : tp3HdrFirstPktOff+4]))

	for range numPkts {
		if pktOff <= 0 || pktOff+tp3PktHdrAligned > len(block) {
			break
		}
		nextOff := int(binary.LittleEndian.Uint32(block[pktOff : pktOff+4]))
		snapLen := int(binary.LittleEndian.Uint32(block[pktOff+tp3SnaplenOff : pktOff+tp3SnaplenOff+4]))
		macOff := int(binary.LittleEndian.Uint16(block[pktOff+tp3MacOff : pktOff+tp3MacOff+2]))

		dir := protocol.DirectionIngress
		sllTypePos := pktOff + tp3PktHdrAligned + tp3SllPktTypeOff
		if sllTypePos < len(block) && block[sllTypePos] == unix.PACKET_OUTGOING {
			dir = protocol.DirectionEgress
		}

		frameStart := pktOff + macOff
		frameEnd := frameStart + snapLen
		if macOff > 0 && frameEnd <= len(block) {
			sample, emit := s.agg.IngestFrame(block[frameStart:frameEnd], s.clk.Now().UTC(), dir)
			if emit && out != nil {
				select {
				case out <- sample:
					s.samplesEmitted.Add(1)
				default:
					s.samplesDropped.Add(1)
				}
			}
		}

		if nextOff == 0 {
			break
		}
		pktOff += nextOff
	}
}

// ApplyXDPFilter returns ErrUnsupportedPlatform on AF_PACKET fallback (packet
// dropping in AF_PACKET mode is handled by nftables/iptables firewall backends).
func (s *AFPacketSource) ApplyXDPFilter(_ context.Context, _ XDPFilter) error {
	return errors.New("capture: XDP filters require XDP mode; use firewall backend in AF_PACKET fallback")
}

func (s *AFPacketSource) RemoveXDPFilter(_ context.Context, _ string) error { return nil }

func (s *AFPacketSource) RawRingSnapshot(window time.Duration) ([]RawPacket, error) {
	return s.agg.RawRingSnapshot(window), nil
}

func (s *AFPacketSource) Stats() Stats {
	return Stats{
		Mode:           ModeAFPacketTPacketV3,
		EgressMode:     EgressModeAFPacket,
		SamplesEmitted: s.samplesEmitted.Load(),
		SamplesDropped: s.samplesDropped.Load(),
	}
}

func (s *AFPacketSource) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if len(s.ring) > 0 {
			if err := unix.Munmap(s.ring); err != nil {
				closeErr = err
			}
		}
		if s.fd >= 0 {
			if err := unix.Close(s.fd); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	})
	return closeErr
}

func loadBlockStatus(block []byte) uint32 {
	ptr := (*uint32)(unsafe.Pointer(&block[tp3HdrStatusOff]))
	return atomic.LoadUint32(ptr)
}

func storeBlockStatus(block []byte, status uint32) {
	ptr := (*uint32)(unsafe.Pointer(&block[tp3HdrStatusOff]))
	atomic.StoreUint32(ptr, status)
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | v>>8 //nolint:mnd // Network byte order swap for uint16.
}
