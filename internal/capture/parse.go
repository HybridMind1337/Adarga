package capture

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	ethHeaderLen   = 14
	vlanHeaderLen  = 4
	etherTypeIPv4  = 0x0800
	etherTypeIPv6  = 0x86DD
	etherType8021Q = 0x8100
	etherType8021A = 0x88A8
	ipv4MinLen     = 20
	ipv6HeaderLen  = 40
	tcpMinLen      = 20
	udpHeaderLen   = 8
	tcpFlagsOffset = 13
	tcpDataOffByte = 12
	tcpFlagMask    = 0x3F
	maxVLANTags    = 2
	maxUint16      = 65535
)

// ParseFrame decodes a raw Ethernet frame (with up to 2 VLAN tags, IPv4/IPv6,
// and TCP/UDP/ICMP) into a PacketSample with zero external or CGO dependencies.
func ParseFrame(frame []byte, at time.Time, dir protocol.Direction) (PacketSample, bool) {
	if len(frame) < ethHeaderLen {
		return PacketSample{}, false
	}

	ethType := binary.BigEndian.Uint16(frame[12:14])
	off := ethHeaderLen
	for range maxVLANTags {
		if ethType != etherType8021Q && ethType != etherType8021A {
			break
		}
		if len(frame) < off+vlanHeaderLen {
			return PacketSample{}, false
		}
		ethType = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += vlanHeaderLen
	}

	var sample PacketSample
	sample.Timestamp = at
	sample.Direction = dir
	if len(frame) > maxUint16 {
		sample.Length = maxUint16
	} else {
		sample.Length = uint16(len(frame)) //nolint:gosec // Bounded by maxUint16 check.
	}

	var (
		ipProto byte
		l4Off   int
		ok      bool
	)
	switch ethType {
	case etherTypeIPv4:
		ipProto, l4Off, ok = parseIPv4(frame, off, &sample)
	case etherTypeIPv6:
		ipProto, l4Off, ok = parseIPv6(frame, off, &sample)
	default:
		return PacketSample{}, false
	}
	if !ok {
		return PacketSample{}, false
	}

	sample.Transport = ipProtoToTransport(ipProto)
	parseL4(frame, l4Off, sample.Transport, &sample)
	return sample, true
}

func parseIPv4(frame []byte, off int, out *PacketSample) (proto byte, l4Off int, ok bool) {
	if len(frame) < off+ipv4MinLen {
		return 0, 0, false
	}
	ihl := int(frame[off]&0x0F) * 4 //nolint:mnd // IPv4 IHL is in 32-bit words.
	if ihl < ipv4MinLen || len(frame) < off+ihl {
		return 0, 0, false
	}
	out.TTL = frame[off+8]
	out.SrcIP = netip.AddrFrom4([4]byte(frame[off+12 : off+16]))
	out.DstIP = netip.AddrFrom4([4]byte(frame[off+16 : off+20]))
	return frame[off+9], off + ihl, true
}

func parseIPv6(frame []byte, off int, out *PacketSample) (proto byte, l4Off int, ok bool) {
	if len(frame) < off+ipv6HeaderLen {
		return 0, 0, false
	}
	out.TTL = frame[off+7]
	out.SrcIP = netip.AddrFrom16([16]byte(frame[off+8 : off+24]))
	out.DstIP = netip.AddrFrom16([16]byte(frame[off+24 : off+40]))
	return frame[off+6], off + ipv6HeaderLen, true
}

func parseL4(frame []byte, l4Off int, tr protocol.Transport, out *PacketSample) {
	var payloadOff int
	switch tr {
	case protocol.TransportTCP:
		if len(frame) < l4Off+tcpMinLen {
			return
		}
		out.SrcPort = binary.BigEndian.Uint16(frame[l4Off : l4Off+2])
		out.DstPort = binary.BigEndian.Uint16(frame[l4Off+2 : l4Off+4])
		out.TCPFlags = frame[l4Off+tcpFlagsOffset] & tcpFlagMask
		doff := int(frame[l4Off+tcpDataOffByte]>>4) * 4 //nolint:mnd // TCP data offset is in 32-bit words.
		if doff >= tcpMinLen && l4Off+doff <= len(frame) {
			payloadOff = l4Off + doff
		}
	case protocol.TransportUDP:
		if len(frame) < l4Off+udpHeaderLen {
			return
		}
		out.SrcPort = binary.BigEndian.Uint16(frame[l4Off : l4Off+2])
		out.DstPort = binary.BigEndian.Uint16(frame[l4Off+2 : l4Off+4])
		payloadOff = l4Off + udpHeaderLen
	case protocol.TransportICMP, protocol.TransportAny:
		return
	}

	if payloadOff > 0 && payloadOff < len(frame) {
		n := copy(out.Payload[:], frame[payloadOff:])
		out.PayloadLen = uint8(n) //nolint:gosec // Bounded by SamplePayloadBytes (64).
	}
}

// ValidateXDPFilter verifies verifier bounds and fail-open TTL requirements
// before installing an XDPFilter into the kernel map or fallback evaluator.
func ValidateXDPFilter(f XDPFilter) error {
	if f.ID == "" {
		return fmt.Errorf("%w: filter ID must not be empty", ErrInvalidFilter)
	}
	if f.Duration <= 0 && f.ExpiresMonoNS == 0 {
		return fmt.Errorf("%w: positive duration or monotonic deadline required", ErrInvalidFilter)
	}
	if f.Duration > defaults.MaxRuleTTL {
		return fmt.Errorf("%w: duration %v exceeds max %v", ErrInvalidFilter, f.Duration, defaults.MaxRuleTTL)
	}
	if f.MatchCount > MaxPayloadMatches {
		return fmt.Errorf("%w: match_count %d > %d", ErrInvalidFilter, f.MatchCount, MaxPayloadMatches)
	}
	for i := range int(f.MatchCount) {
		m := f.Matches[i]
		if m.Length == 0 || m.Length > MaxPayloadMatchLen {
			return fmt.Errorf("%w: clause %d length %d out of [1..%d]", ErrInvalidFilter, i, m.Length, MaxPayloadMatchLen)
		}
		if m.Offset > MaxPayloadMatchOffset {
			return fmt.Errorf("%w: clause %d offset %d > %d", ErrInvalidFilter, i, m.Offset, MaxPayloadMatchOffset)
		}
	}
	return nil
}

// MatchXDPFilter evaluates f against pkt in pure Go using the exact same rules
// and CLOCK_MONOTONIC fail-open expiry as bpf/adarga_xdp.c.
func MatchXDPFilter(f XDPFilter, pkt PacketSample, nowMonoNS uint64) bool {
	if f.ExpiresMonoNS == 0 || nowMonoNS > f.ExpiresMonoNS {
		return false
	}
	if f.Transport != protocol.TransportAny && f.Transport != pkt.Transport {
		return false
	}
	if f.DstPort != 0 && f.DstPort != pkt.DstPort {
		return false
	}
	if f.MinLen != 0 && pkt.Length < f.MinLen {
		return false
	}
	if f.MaxLen != 0 && pkt.Length > f.MaxLen {
		return false
	}
	if f.TTL != 0 && pkt.TTL != f.TTL {
		return false
	}
	if f.SrcPortMin != 0 && pkt.SrcPort < f.SrcPortMin {
		return false
	}
	if f.SrcPortMax != 0 && pkt.SrcPort > f.SrcPortMax {
		return false
	}
	for i := range int(f.MatchCount) {
		m := f.Matches[i]
		end := int(m.Offset) + int(m.Length)
		if end > int(pkt.PayloadLen) {
			return false
		}
		for j := range int(m.Length) {
			b := pkt.Payload[int(m.Offset)+j]
			if (b & m.Mask[j]) != (m.Value[j] & m.Mask[j]) {
				return false
			}
		}
	}
	return true
}

func ipProtoToTransport(proto uint8) protocol.Transport {
	switch proto {
	case protocol.IPProtoTCP:
		return protocol.TransportTCP
	case protocol.IPProtoUDP:
		return protocol.TransportUDP
	case protocol.IPProtoICMP, protocol.IPProtoICMPv6:
		return protocol.TransportICMP
	default:
		return protocol.TransportAny
	}
}

func transportToIPProto(tr protocol.Transport) uint8 {
	switch tr {
	case protocol.TransportTCP:
		return protocol.IPProtoTCP
	case protocol.TransportUDP:
		return protocol.IPProtoUDP
	case protocol.TransportICMP:
		return protocol.IPProtoICMP
	default:
		return 0
	}
}
