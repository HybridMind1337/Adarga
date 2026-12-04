package capture

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func buildTestUDPFrame(srcIP, dstIP [4]byte, srcPort, dstPort uint16, ttl uint8, vlanID uint16, payload []byte) []byte {
	ethLen := 14
	if vlanID > 0 {
		ethLen += 4
	}
	ipLen := 20
	udpLen := 8 + len(payload)
	buf := make([]byte, ethLen+ipLen+udpLen)

	off := 12
	if vlanID > 0 {
		binary.BigEndian.PutUint16(buf[off:off+2], etherType8021Q)
		binary.BigEndian.PutUint16(buf[off+2:off+4], vlanID)
		off += 4
	}
	binary.BigEndian.PutUint16(buf[off:off+2], etherTypeIPv4)
	off += 2

	buf[off] = 0x45 // IPv4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(ipLen+udpLen))
	buf[off+8] = ttl
	buf[off+9] = protocol.IPProtoUDP
	copy(buf[off+12:off+16], srcIP[:])
	copy(buf[off+16:off+20], dstIP[:])
	off += ipLen

	binary.BigEndian.PutUint16(buf[off:off+2], srcPort)
	binary.BigEndian.PutUint16(buf[off+2:off+4], dstPort)
	binary.BigEndian.PutUint16(buf[off+4:off+6], uint16(udpLen))
	copy(buf[off+8:], payload)
	return buf
}

func buildTestIPv6TCPFrame(srcIP, dstIP [16]byte, srcPort, dstPort uint16, flags uint8) []byte {
	buf := make([]byte, 14+40+20)
	binary.BigEndian.PutUint16(buf[12:14], etherTypeIPv6)
	buf[14] = 0x60
	buf[14+6] = protocol.IPProtoTCP
	buf[14+7] = 64
	copy(buf[14+8:14+24], srcIP[:])
	copy(buf[14+24:14+40], dstIP[:])

	l4 := 54
	binary.BigEndian.PutUint16(buf[l4:l4+2], srcPort)
	binary.BigEndian.PutUint16(buf[l4+2:l4+4], dstPort)
	buf[l4+12] = 0x50 // TCP data offset 20 bytes
	buf[l4+13] = flags
	return buf
}

func TestParseFrameVLANIPv4AndIPv6(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	a2s := append([]byte{0xff, 0xff, 0xff, 0xff, 'T'}, []byte("Source Engine Query\x00")...)
	frame := buildTestUDPFrame([4]byte{198, 51, 100, 7}, [4]byte{203, 0, 113, 1}, 54321, 27015, 57, 100, a2s)

	pkt, ok := ParseFrame(frame, now, protocol.DirectionIngress)
	if !ok {
		t.Fatal("ParseFrame failed on valid VLAN+IPv4+UDP frame")
	}
	if pkt.SrcIP != netip.MustParseAddr("198.51.100.7") || pkt.DstPort != 27015 || pkt.TTL != 57 {
		t.Fatalf("unexpected parsed fields: %+v", pkt)
	}
	if pkt.Transport != protocol.TransportUDP || int(pkt.PayloadLen) != len(a2s) {
		t.Fatalf("unexpected transport/payload: tr=%v len=%d", pkt.Transport, pkt.PayloadLen)
	}

	src6 := netip.MustParseAddr("2001:db8::1").As16()
	dst6 := netip.MustParseAddr("2001:db8::2").As16()
	v6Frame := buildTestIPv6TCPFrame(src6, dst6, 40000, 443, tcpFlagSYN)
	pkt6, ok := ParseFrame(v6Frame, now, protocol.DirectionIngress)
	if !ok || pkt6.Transport != protocol.TransportTCP || pkt6.TCPFlags != tcpFlagSYN || pkt6.DstPort != 443 {
		t.Fatalf("unexpected IPv6 TCP parse: (%+v, %v)", pkt6, ok)
	}
}

func TestXDPFilterValidationAndMonotonicExpiryMatch(t *testing.T) {
	t.Parallel()

	var sig PayloadMatch
	sig.Offset = 0
	sig.Length = 5
	copy(sig.Value[:], []byte{0xff, 0xff, 0xff, 0xff, 'T'})
	copy(sig.Mask[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff})

	filter := XDPFilter{
		ID:            "a2s-flood-sig",
		DstPort:       27015,
		Transport:     protocol.TransportUDP,
		MatchCount:    1,
		Matches:       [MaxPayloadMatches]PayloadMatch{sig},
		Duration:      30 * time.Second,
		ExpiresMonoNS: 5_000_000_000,
	}
	if err := ValidateXDPFilter(filter); err != nil {
		t.Fatalf("ValidateXDPFilter valid: %v", err)
	}

	bad := filter
	bad.Duration = 0
	bad.ExpiresMonoNS = 0
	if err := ValidateXDPFilter(bad); !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("zero duration got %v, want ErrInvalidFilter", err)
	}

	frame := buildTestUDPFrame([4]byte{198, 51, 100, 9}, [4]byte{203, 0, 113, 1}, 12345, 27015, 64, 0, []byte{0xff, 0xff, 0xff, 0xff, 'T', 'S'})
	pkt, _ := ParseFrame(frame, time.Now(), protocol.DirectionIngress)

	if !MatchXDPFilter(filter, pkt, 4_000_000_000) {
		t.Fatal("filter should match before monotonic deadline")
	}
	if MatchXDPFilter(filter, pkt, 5_000_000_001) {
		t.Fatal("filter MUST fail-open after monotonic deadline")
	}
}

func TestPacketAggregatorRateCapTalkersAndRawRing(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewManual(start, 1000)
	agg, err := newPacketAggregator(clk, 1, 5)
	if err != nil {
		t.Fatalf("newPacketAggregator: %v", err)
	}

	frame := buildTestUDPFrame([4]byte{198, 51, 100, 20}, [4]byte{203, 0, 113, 1}, 11111, 27015, 64, 0, []byte("hello"))
	emitted := 0
	for range 20 {
		if _, ok := agg.IngestFrame(frame, clk.Now(), protocol.DirectionIngress); ok {
			emitted++
		}
	}
	if emitted != 5 {
		t.Fatalf("rate-capped emitted = %d, want 5", emitted)
	}

	counters := agg.Counters()
	if len(counters) != 1 || counters[0].Packets != 20 || counters[0].DstPort != 27015 {
		t.Fatalf("unexpected counters: %+v", counters)
	}
	talkers := agg.TopTalkers(5)
	if len(talkers) != 1 || talkers[0].Packets != 20 {
		t.Fatalf("unexpected talkers: %+v", talkers)
	}
	raw := agg.RawRingSnapshot(time.Minute)
	if len(raw) != 20 {
		t.Fatalf("raw ring len = %d, want 20", len(raw))
	}
}
