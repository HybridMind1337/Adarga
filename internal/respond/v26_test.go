package respond_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/firewall"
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

func TestSelfLearningHooksWarmupPeersRegularsAndUnbanFeedback(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	guard := firewall.NewGuard(nil, nil, []uint16{22})
	eng, err := respond.NewEngine(respond.Options{Guard: guard})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	steamPeer := netip.MustParseAddr("208.64.200.52")
	regularPlayer := netip.MustParseAddr("198.51.100.40")
	attacker := netip.MustParseAddr("198.51.100.99")

	scale := 1.0
	fpCalls := 0
	eng.SetSelfLearningHooks(respond.SelfLearningHooks{
		PortWarmupCheck:     func(port uint16) bool { return port == 28015 },
		OutboundPeerCheck:   func(ip netip.Addr) bool { return ip == steamPeer },
		TrustedRegularCheck: func(ip netip.Addr) bool { return ip == regularPlayer },
		AutoTuneScale:       func(_, _ string) float64 { return scale },
		OnFalsePositive: func(_ context.Context, svc, det string) {
			if svc == "udp:27015" && det == "net_udp_flood" {
				fpCalls++
				scale = 1.5
			}
		},
	})

	// 1. Newly discovered port 28015 in shadow warm-up stays LevelObserve (zero bans).
	warmDecs, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "net_udp_flood",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:28015",
		DstPort:   28015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources:   []netip.Addr{attacker},
		Evidence:  detect.Evidence{Observed: 5000, Threshold: 4000, Confidence: 1.0, Summary: "new server burst"},
	}})
	if err != nil || len(warmDecs) != 1 || warmDecs[0].Level != respond.LevelObserve {
		t.Fatalf("expected LevelObserve for warming-up port 28015, got %+v err=%v", warmDecs, err)
	}

	// 2. Existing port 27015 stays active: skips steamPeer and regularPlayer, bans attacker only!
	decs, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "net_udp_flood",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources:   []netip.Addr{steamPeer, regularPlayer, attacker},
		Evidence:  detect.Evidence{Observed: 5000, Threshold: 4000, Confidence: 1.0, Summary: "flood"},
	}})
	if err != nil || len(decs) != 1 || decs[0].Target != "198.51.100.99/32" {
		t.Fatalf("expected only attacker banned (peer & regular protected), got %+v err=%v", decs, err)
	}

	// 3. Operator self-healing feedback: if scale rises to 1.5x, 5000 < 4000*1.5 stays LevelObserve!
	scale = 1.5
	tunedDecs, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "net_udp_flood",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources:   []netip.Addr{attacker},
		Evidence:  detect.Evidence{Observed: 5000, Threshold: 4000, Confidence: 1.0, Summary: "borderline spike"},
	}})
	if err != nil || len(tunedDecs) != 1 || tunedDecs[0].Level != respond.LevelObserve {
		t.Fatalf("expected FP auto-tune to hold borderline spike in LevelObserve, got %+v err=%v", tunedDecs, err)
	}
	_ = fpCalls
}
