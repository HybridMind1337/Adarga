package net_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	detnet "github.com/hybridmind1337/adarga/internal/detect/net"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/learn"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestVolumetricOverCapacityAndEgressDetectors(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	det := detnet.NewVolumetricDetector()
	findings, err := det.Evaluate(ctx, detect.Snapshot{
		At: now,
		Inventory: discovery.Inventory{
			Network: discovery.NetworkInfo{
				PrimaryInterface: "eth0",
				Interfaces:       []discovery.InterfaceInfo{{Name: "eth0", SpeedMbps: 1000, IsPublic: true}},
			},
		},
		Traffic: metrics.Snapshot{
			IngressPPS: 20000,
			IngressBPS: 950_000_000, // 95% of 1000 Mbps -> OverCapacity
			EgressPPS:  20000,       // Outbound flood -> EgressAbuse
		},
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (over_capacity, volumetric, egress_abuse), got %d: %+v", len(findings), findings)
	}
}

func TestSYNUDPICMPAndGameDetectors(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	// Build 15 dispersed spoofed SYN talkers (1 packet each -> Spoofed=true).
	talkers := make([]capture.TalkerStats, 0, 15)
	for i := range 15 {
		talkers = append(talkers, capture.TalkerStats{
			SrcIP:     netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)}),
			DstPort:   443,
			Transport: protocol.TransportTCP,
			Direction: protocol.DirectionIngress,
			Packets:   1,
		})
	}

	// Build 10 A2S_INFO query samples + 10 DNS amplification UDP samples.
	samples := make([]capture.PacketSample, 0, 20)
	a2s := protocol.BuildA2SInfoRequest(nil)
	for range 10 {
		s := capture.PacketSample{
			DstPort:   27015,
			SrcPort:   50000,
			Transport: protocol.TransportUDP,
			Direction: protocol.DirectionIngress,
		}
		s.PayloadLen = uint8(copy(s.Payload[:], a2s))
		samples = append(samples, s, capture.PacketSample{
			DstPort:   9987,
			SrcPort:   53, // DNS reflector
			Transport: protocol.TransportUDP,
			Direction: protocol.DirectionIngress,
		})
	}

	snap := detect.Snapshot{
		At: now,
		Inventory: discovery.Inventory{
			Services: []discovery.ServiceInfo{
				{Port: 27015, Transport: protocol.TransportUDP, Protocol: protocol.ProtocolGoldSrc},
			},
		},
		Traffic: metrics.Snapshot{
			ICMPPPS: 500,
			Ports: []metrics.PortRate{
				{
					Key:    metrics.PortKey{DstPort: 443, Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress},
					PPS:    1000,
					SYNPPS: 900,
					ACKPPS: 10,
				},
				{
					Key: metrics.PortKey{DstPort: 27015, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress},
					PPS: 25000,
				},
				{
					Key: metrics.PortKey{DstPort: 9987, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress},
					PPS: 12000,
				},
			},
			TopTalkers: talkers,
		},
		Samples: samples,
	}

	synF, err := detnet.NewSYNFloodDetector().Evaluate(ctx, snap)
	if err != nil || len(synF) != 1 || !synF[0].Spoofed {
		t.Fatalf("SYNFloodDetector got (%+v, %v), want 1 spoofed finding", synF, err)
	}

	udpF, err := detnet.NewUDPFloodDetector().Evaluate(ctx, snap)
	if err != nil || len(udpF) != 2 {
		t.Fatalf("UDPFloodDetector got (%d, %v), want 2 findings", len(udpF), err)
	}

	icmpF, err := detnet.NewICMPFloodDetector().Evaluate(ctx, snap)
	if err != nil || len(icmpF) != 1 || icmpF[0].Category != detect.CategoryICMPFlood {
		t.Fatalf("ICMPFloodDetector got (%+v, %v), want 1 ICMP finding", icmpF, err)
	}

	gameF, err := detnet.NewGameQueryDetector().Evaluate(ctx, snap)
	if err != nil || len(gameF) != 1 || gameF[0].Category != detect.CategoryGameQuery {
		t.Fatalf("GameQueryDetector got (%+v, %v), want 1 GameQuery finding", gameF, err)
	}
}

func TestGameQueryDetectsFiveMRakNetAndWireGuardFloods(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	fiveMPayload := []byte("\xff\xff\xff\xffgetinfo xyz")
	rakNetPayload := []byte{
		0x01, 0, 0, 0, 0, 0, 0, 0, 1,
		0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe,
		0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
	}
	wgPayload := make([]byte, 148)
	wgPayload[0] = 0x01

	makeSample := func(port uint16, payload []byte) capture.PacketSample {
		s := capture.PacketSample{
			SrcIP:     netip.MustParseAddr("198.51.100.77"),
			DstPort:   port,
			Transport: protocol.TransportUDP,
			Direction: protocol.DirectionIngress,
			Length:    uint16(len(payload)) + 28,
		}
		s.PayloadLen = uint8(copy(s.Payload[:], payload))
		return s
	}

	samples := make([]capture.PacketSample, 0, 30)
	for range 10 {
		samples = append(samples,
			makeSample(30120, fiveMPayload),
			makeSample(19132, rakNetPayload),
			makeSample(51820, wgPayload),
		)
	}

	snap := detect.Snapshot{
		At: now,
		Traffic: metrics.Snapshot{
			Ports: []metrics.PortRate{
				{Key: metrics.PortKey{DstPort: 30120, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress}, PPS: 1200},
				{Key: metrics.PortKey{DstPort: 19132, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress}, PPS: 1200},
				{Key: metrics.PortKey{DstPort: 51820, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress}, PPS: 1200},
			},
		},
		Samples: samples,
	}

	findings, err := detnet.NewGameQueryDetector().Evaluate(ctx, snap)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (FiveM, RakNet, WireGuard), got %d: %+v", len(findings), findings)
	}
}

func TestCS16Full32PlayerServerNeverTriggersFalsePositiveOrKicksPlayers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	// Simulate two full 32-slot CS 1.6 (GoldSrc/ReHLDS) servers on UDP:27015 and UDP:27016:
	// 64 legitimate players each sending 100 PPS ingress + 100 PPS egress (6,400 PPS total each way),
	// including normal GoldSrc gameplay packets starting with little-endian sequence 01 00 00 00.
	talkers := make([]capture.TalkerStats, 0, 128)
	samples := make([]capture.PacketSample, 0, 64)
	goldSrcGameplay := []byte{0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}

	for i := range 64 {
		port := uint16(27015)
		if i >= 32 {
			port = 27016
		}
		playerIP := netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)})
		talkers = append(talkers,
			capture.TalkerStats{SrcIP: playerIP, DstPort: port, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress, Packets: 100},
			capture.TalkerStats{SrcIP: playerIP, DstPort: port, Transport: protocol.TransportUDP, Direction: protocol.DirectionEgress, Packets: 100},
		)
		s := capture.PacketSample{
			SrcIP:     playerIP,
			DstPort:   port,
			SrcPort:   27005,
			Transport: protocol.TransportUDP,
			Direction: protocol.DirectionIngress,
			Length:    uint16(len(goldSrcGameplay)) + 28,
		}
		s.PayloadLen = uint8(copy(s.Payload[:], goldSrcGameplay))
		samples = append(samples, s)
	}

	snap := detect.Snapshot{
		At: now,
		Inventory: discovery.Inventory{
			Services: []discovery.ServiceInfo{
				{Port: 27015, Transport: protocol.TransportUDP, Protocol: protocol.ProtocolGoldSrc},
				{Port: 27016, Transport: protocol.TransportUDP, Protocol: protocol.ProtocolGoldSrc},
			},
			Network: discovery.NetworkInfo{
				PrimaryInterface: "eth0",
				Interfaces:       []discovery.InterfaceInfo{{Name: "eth0", SpeedMbps: 1000, IsPublic: true}},
			},
		},
		Traffic: metrics.Snapshot{
			IngressPPS: 6400,
			IngressBPS: 25_000_000,
			EgressPPS:  6400,
			EgressBPS:  40_000_000,
			Ports: []metrics.PortRate{
				{Key: metrics.PortKey{DstPort: 27015, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress}, PPS: 3200},
				{Key: metrics.PortKey{DstPort: 27016, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress}, PPS: 3200},
			},
			TopTalkers: talkers,
		},
		Samples: samples,
	}

	for _, det := range []detect.Detector{
		detnet.NewVolumetricDetector(),
		detnet.NewUDPFloodDetector(),
		detnet.NewICMPFloodDetector(),
		detnet.NewSYNFloodDetector(),
		detnet.NewGameQueryDetector(),
		detnet.NewPortScanDetector(),
	} {
		findings, err := det.Evaluate(ctx, snap)
		if err != nil {
			t.Fatalf("%s Evaluate error: %v", det.Name(), err)
		}
		if len(findings) != 0 {
			t.Fatalf("FULL CS 1.6 SERVER FALSE POSITIVE from %s: %+v", det.Name(), findings)
		}
	}
}

func TestTenMixedGameServersAutoScaleZeroFalsePositives(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	services := []discovery.ServiceInfo{
		{ID: "udp:27015", Port: 27015, Transport: protocol.TransportUDP, Process: "hlds_linux", PID: 101},
		{ID: "udp:27016", Port: 27016, Transport: protocol.TransportUDP, Process: "hlds_linux", PID: 102},
		{ID: "udp:27017", Port: 27017, Transport: protocol.TransportUDP, Process: "rehlds", PID: 103},
		{ID: "udp:27020", Port: 27020, Transport: protocol.TransportUDP, Process: "cs2", PID: 104},
		{ID: "udp:27021", Port: 27021, Transport: protocol.TransportUDP, Process: "cs2", PID: 105},
		{ID: "udp:28015", Port: 28015, Transport: protocol.TransportUDP, Process: "RustDedicated", PID: 106},
		{ID: "tcp:28016", Port: 28016, Transport: protocol.TransportTCP, Process: "RustDedicated", PID: 106},
		{ID: "udp:28025", Port: 28025, Transport: protocol.TransportUDP, Process: "RustDedicated", PID: 107},
		{ID: "tcp:25565", Port: 25565, Transport: protocol.TransportTCP, Process: "java", PID: 108},
		{ID: "tcp:25566", Port: 25566, Transport: protocol.TransportTCP, Process: "java", PID: 109},
		{ID: "tcp:3724", Port: 3724, Transport: protocol.TransportTCP, Process: "authserver", PID: 110},
		{ID: "tcp:8085", Port: 8085, Transport: protocol.TransportTCP, Process: "worldserver", PID: 110},
	}
	discovery.EnrichGameWorkloads(services, nil)

	inv := discovery.Inventory{
		Services: services,
		Network: discovery.NetworkInfo{
			PrimaryInterface: "eth0",
			Interfaces:       []discovery.InterfaceInfo{{Name: "eth0", SpeedMbps: 10000, IsPublic: true}},
		},
	}
	prof := discovery.SummarizeWorkloads(inv)
	if prof.TotalGameServers != 10 {
		t.Fatalf("SummarizeWorkloads TotalGameServers = %d, want 10 (byProto=%v)", prof.TotalGameServers, prof.ByProtocol)
	}
	if prof.VolumetricFloorPPS < 90000 || prof.EgressFloorPPS < 90000 {
		t.Fatalf("expected auto-scaled floors >= 90000 pps for 10 game servers, got in=%.0f out=%.0f", prof.VolumetricFloorPPS, prof.EgressFloorPPS)
	}
	if !prof.IsGameTCPPort(25565) || !prof.IsGameTCPPort(8085) || !prof.IsGameUDPPort(28015) || !prof.IsGameUDPPort(27020) {
		t.Fatalf("expected MC/WoW TCP and Rust/CS2 UDP ports to be protected: tcp=%v udp=%v", prof.GameTCPPorts, prof.GameUDPPorts)
	}

	// Simulate heavy legitimate traffic across all 10 full servers: 55,000 PPS each way,
	// 18,000 PPS on Rust, 6,000 PPS on CS2, and 600 SYN/s mass player reconnect on MC/WoW.
	snap := detect.Snapshot{
		At:        now,
		Inventory: inv,
		Traffic: metrics.Snapshot{
			IngressPPS: 55000,
			IngressBPS: 250_000_000,
			EgressPPS:  55000,
			EgressBPS:  400_000_000,
			Ports: []metrics.PortRate{
				{Key: metrics.PortKey{DstPort: 27015, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress}, PPS: 3500},
				{Key: metrics.PortKey{DstPort: 27020, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress}, PPS: 6000},
				{Key: metrics.PortKey{DstPort: 28015, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress}, PPS: 18000},
				{Key: metrics.PortKey{DstPort: 25565, Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress}, PPS: 4000, SYNPPS: 600, ACKPPS: 400},
				{Key: metrics.PortKey{DstPort: 8085, Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress}, PPS: 3500, SYNPPS: 500, ACKPPS: 350},
			},
		},
	}

	for _, det := range []detect.Detector{
		detnet.NewVolumetricDetector(),
		detnet.NewUDPFloodDetector(),
		detnet.NewICMPFloodDetector(),
		detnet.NewSYNFloodDetector(),
		detnet.NewGameQueryDetector(),
		detnet.NewPortScanDetector(),
	} {
		findings, err := det.Evaluate(ctx, snap)
		if err != nil {
			t.Fatalf("%s Evaluate error: %v", det.Name(), err)
		}
		if len(findings) != 0 {
			t.Fatalf("10-SERVER MIXED GAME HOST FALSE POSITIVE from %s: %+v", det.Name(), findings)
		}
	}
}

func TestConntrackAndPortScanWithSelfProbeExclusion(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	ctF, err := detnet.NewConntrackDetector().Evaluate(ctx, detect.Snapshot{
		At:        now,
		Conntrack: learn.ConntrackStats{Count: 62000, Max: 65536, Ratio: 0.946},
	})
	if err != nil || len(ctF) != 1 || ctF[0].Severity != detect.SeverityCritical {
		t.Fatalf("ConntrackDetector got (%+v, %v), want critical conntrack finding", ctF, err)
	}

	// Self-probes from loopback 127.0.0.1 and host IP 203.0.113.10 MUST be excluded,
	// while remote scanner 198.51.100.55 hitting 20 distinct ports MUST be flagged.
	var samples []capture.PacketSample
	for p := uint16(1000); p < 1000+defaults.PortScanDistinctPortsThreshold+5; p++ {
		samples = append(samples,
			capture.PacketSample{
				SrcIP:     netip.MustParseAddr("127.0.0.1"),
				DstPort:   p,
				Transport: protocol.TransportTCP,
				Direction: protocol.DirectionIngress,
				TCPFlags:  0x02,
			},
			capture.PacketSample{
				SrcIP:     netip.MustParseAddr("203.0.113.10"),
				DstPort:   p,
				Transport: protocol.TransportTCP,
				Direction: protocol.DirectionIngress,
				TCPFlags:  0x02,
			},
			capture.PacketSample{
				SrcIP:     netip.MustParseAddr("198.51.100.55"),
				DstPort:   p,
				Transport: protocol.TransportTCP,
				Direction: protocol.DirectionIngress,
				TCPFlags:  0x02,
			},
		)
	}

	scanF, err := detnet.NewPortScanDetector().Evaluate(ctx, detect.Snapshot{
		At: now,
		Inventory: discovery.Inventory{
			Network: discovery.NetworkInfo{
				HostIPs: []netip.Addr{netip.MustParseAddr("203.0.113.10")},
			},
		},
		Samples: samples,
	})
	if err != nil || len(scanF) != 1 || len(scanF[0].Sources) != 1 || scanF[0].Sources[0] != netip.MustParseAddr("198.51.100.55") {
		t.Fatalf("PortScanDetector got (%+v, %v), want ONLY remote scanner 198.51.100.55", scanF, err)
	}
}
