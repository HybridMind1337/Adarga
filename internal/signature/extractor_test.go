package signature_test

import (
	"bytes"
	"testing"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/signature"
)

func makeUDPSample(srcPort, pktLen uint16, ttl uint8, payload []byte) capture.PacketSample {
	s := capture.PacketSample{
		DstPort:   27015,
		SrcPort:   srcPort,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Length:    pktLen,
		TTL:       ttl,
	}
	n := copy(s.Payload[:], payload)
	s.PayloadLen = uint8(n)
	return s
}

func TestExtractA2SFloodSignatureRejectsBaselineFalsePositives(t *testing.T) {
	t.Parallel()

	ext := signature.NewExtractor()

	// 40 spoofed A2S_INFO flood samples with varying source ports/TTLs but identical query payload.
	attack := make([]capture.PacketSample, 0, 40)
	a2s := append([]byte{0xff, 0xff, 0xff, 0xff, 'T'}, []byte("Source Engine Query\x00")...)
	for i := range 40 {
		attack = append(attack, makeUDPSample(uint16(30000+i), 67, uint8(50+i%20), a2s))
	}

	// 100 legitimate gameplay samples on the SAME port (varying payloads, not starting with 0xFFFFFFFF).
	baseline := make([]capture.PacketSample, 0, 100)
	for i := range 100 {
		gamePkt := []byte{byte(0x01 + i%10), byte(i), 0x42, 0x11, 0x99, byte(i * 3), 0xAA, 0xBB}
		baseline = append(baseline, makeUDPSample(uint16(40000+i), uint16(80+i%40), uint8(55+i%10), gamePkt))
	}

	filter, ok := ext.Extract(attack, baseline, 27015, protocol.TransportUDP)
	if !ok {
		t.Fatal("expected Extract to derive a valid XDPFilter for A2S_INFO flood")
	}
	if filter.MatchCount == 0 {
		t.Fatalf("expected at least 1 PayloadMatch clause, got %+v", filter)
	}
	if !bytes.Equal(filter.Matches[0].Value[:5], []byte{0xff, 0xff, 0xff, 0xff, 'T'}) {
		t.Fatalf("unexpected extracted payload prefix: %x", filter.Matches[0].Value[:filter.Matches[0].Length])
	}
	if err := capture.ValidateXDPFilter(filter); err != nil {
		t.Fatalf("extracted filter failed ValidateXDPFilter: %v", err)
	}
}

func TestExtractRefusesIndistinguishableRandomFlood(t *testing.T) {
	t.Parallel()

	ext := signature.NewExtractor()

	attack := make([]capture.PacketSample, 0, 30)
	baseline := make([]capture.PacketSample, 0, 30)
	for i := range 30 {
		// Identical distributions for attack and baseline -> must NOT emit a filter!
		p := []byte{byte(i), byte(i * 7), byte(i * 13), byte(i * 19)}
		attack = append(attack, makeUDPSample(uint16(10000+i), uint16(60+i), uint8(50+i%10), p))
		baseline = append(baseline, makeUDPSample(uint16(10000+i), uint16(60+i), uint8(50+i%10), p))
	}

	if filter, ok := ext.Extract(attack, baseline, 27015, protocol.TransportUDP); ok {
		t.Fatalf("expected Extract to refuse unsafe broad filter, got %+v", filter)
	}
}
