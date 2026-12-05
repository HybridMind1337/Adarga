package respond_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
)

func TestBuildGameQueryXDPFiltersMatchesOnlyQueries(t *testing.T) {
	t.Parallel()

	samples := make([]capture.PacketSample, 0, 20)
	// 5 A2S_INFO query packets
	a2s := protocol.BuildA2SInfoRequest(nil)
	for range 5 {
		var s capture.PacketSample
		s.Direction = protocol.DirectionIngress
		s.Transport = protocol.TransportUDP
		s.DstPort = 27015
		s.PayloadLen = uint8(min(len(a2s), len(s.Payload)))
		copy(s.Payload[:], a2s)
		samples = append(samples, s)
	}
	// 5 RakNet Unconnected Ping packets on port 19132
	for range 5 {
		var s capture.PacketSample
		s.Direction = protocol.DirectionIngress
		s.Transport = protocol.TransportUDP
		s.DstPort = 19132
		s.Payload[0] = protocol.RakNetPingID1
		copy(s.Payload[protocol.RakNetMagicOffset:], protocol.RakNetOfflineMagic[:])
		s.PayloadLen = 25
		samples = append(samples, s)
	}
	// 10 normal GoldSrc gameplay packets on port 27015 (sequence header, NOT 0xFFFFFFFF)
	for i := range 10 {
		var s capture.PacketSample
		s.Direction = protocol.DirectionIngress
		s.Transport = protocol.TransportUDP
		s.DstPort = 27015
		s.Payload[0] = byte(i + 1)
		s.Payload[1] = 0x00
		s.Payload[2] = 0x00
		s.Payload[3] = 0x00
		s.Payload[4] = 0x01
		s.PayloadLen = 32
		samples = append(samples, s)
	}

	valveFilters := respond.BuildGameQueryXDPFilters(27015, samples, 2*time.Minute)
	if len(valveFilters) != 1 {
		t.Fatalf("expected 1 A2S_INFO XDP filter for UDP:27015, got %d", len(valveFilters))
	}
	f := valveFilters[0]
	if f.MatchCount != 1 || f.Matches[0].Length != protocol.ValveHeaderLen || f.Matches[0].Value[4] != protocol.A2SInfoRequestHeader {
		t.Fatalf("unexpected Valve XDP filter: %+v", f)
	}

	rakFilters := respond.BuildGameQueryXDPFilters(19132, samples, 2*time.Minute)
	if len(rakFilters) != 1 || rakFilters[0].MatchCount != capture.MaxPayloadMatches {
		t.Fatalf("expected 1 RakNet XDP filter with 2 clauses for UDP:19132, got %+v", rakFilters)
	}
}

func TestGeoShieldFailOpenAndPlayerProtection(t *testing.T) {
	t.Parallel()

	gs := respond.NewGeoShield()
	now := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)

	gs.Set(respond.GeoShieldPolicy{
		Active:           true,
		AllowedCountries: []string{"bg", "DE"},
		AllowedASNs:      []uint32{6802},
		ExpiresAt:        now.Add(15 * time.Minute),
		IssuedBy:         "enriko",
		Reason:           "emergency botnet shield",
	}, now)

	foreignIP := netip.MustParseAddr("198.51.100.77")
	localIP := netip.MustParseAddr("192.168.1.50")

	if blocked, _ := gs.ShouldBlock(foreignIP, "BG", 0, now, false); blocked {
		t.Fatal("allowed country BG must not be blocked")
	}
	if blocked, _ := gs.ShouldBlock(foreignIP, "US", 6802, now, false); blocked {
		t.Fatal("allowed ASN 6802 must not be blocked")
	}
	if blocked, _ := gs.ShouldBlock(foreignIP, "CN", 4134, now, true); blocked {
		t.Fatal("connected active player must NEVER be blocked by GeoShield")
	}
	if blocked, _ := gs.ShouldBlock(localIP, "", 0, now, false); blocked {
		t.Fatal("private RFC1918 IP must never be blocked by GeoShield")
	}
	if blocked, rem := gs.ShouldBlock(foreignIP, "CN", 4134, now, false); !blocked || rem != 15*time.Minute {
		t.Fatalf("expected foreign non-allowed IP to be blocked with 15m remaining, got blocked=%t rem=%s", blocked, rem)
	}

	// Fail-open after expiry.
	if blocked, _ := gs.ShouldBlock(foreignIP, "CN", 4134, now.Add(16*time.Minute), false); blocked {
		t.Fatal("GeoShield must fail-open after ExpiresAt")
	}
}
