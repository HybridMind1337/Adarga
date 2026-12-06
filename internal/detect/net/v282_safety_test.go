package net_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/detect"
	detnet "github.com/hybridmind1337/adarga/internal/detect/net"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestPortScanIgnoresDNSRepliesAndGameServerBrowsers(t *testing.T) {
	t.Parallel()

	det := detnet.NewPortScanDetector()
	now := time.Now().UTC()

	// 1. Cloudflare DNS (1.1.1.1) replying to 25 ephemeral client ports (40000..40024)
	//    must NEVER be flagged as a port scanner.
	dnsIP := netip.MustParseAddr("1.1.1.1")
	samples := make([]capture.PacketSample, 0, 50)
	for i := range 25 {
		samples = append(samples, capture.PacketSample{
			SrcIP:     dnsIP,
			SrcPort:   53,
			DstPort:   uint16(40000 + i),
			Transport: protocol.TransportUDP,
			Direction: protocol.DirectionIngress,
		})
	}

	// 2. A player refreshing their CS 1.6 server browser across 18 hosted game servers
	//    (UDP:27015..27032) must NEVER be flagged as a port scanner.
	playerIP := netip.MustParseAddr("198.51.100.55")
	svcs := make([]discovery.ServiceInfo, 0, 18)
	for i := range 18 {
		port := uint16(27015 + i)
		svcs = append(svcs, discovery.ServiceInfo{
			ID:        fmt.Sprintf("cs16-%d", port),
			Port:      port,
			Transport: protocol.TransportUDP,
			Protocol:  protocol.ProtocolGoldSrc,
			Confirmed: true,
		})
		samples = append(samples, capture.PacketSample{
			SrcIP:     playerIP,
			SrcPort:   51234,
			DstPort:   port,
			Transport: protocol.TransportUDP,
			Direction: protocol.DirectionIngress,
		})
	}

	findings, err := det.Evaluate(t.Context(), detect.Snapshot{
		At:        now,
		Samples:   samples,
		Inventory: discovery.Inventory{Services: svcs},
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("DNS replies and game server browser refreshes must not trigger port scan, got: %+v", findings)
	}
}

func TestSYNFloodNeverSweepsLowRateLegitimateUsersIntoBanSources(t *testing.T) {
	t.Parallel()

	det := detnet.NewSYNFloodDetector()
	now := time.Now().UTC()
	legitUser := netip.MustParseAddr("198.51.100.10")
	attacker := netip.MustParseAddr("198.51.100.99")

	// Mature baseline via fake baseline mock isn't needed if we just verify topSources filtering;
	// verify via full Evaluate with high traffic & talkers.
	snap := detect.Snapshot{
		At: now,
		Traffic: metrics.Snapshot{
			Ports: []metrics.PortRate{{
				Key:    metrics.PortKey{DstPort: 443, Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress},
				PPS:    800,
				SYNPPS: 700,
				ACKPPS: 50,
			}},
			TopTalkers: []capture.TalkerStats{
				{SrcIP: legitUser, DstPort: 443, Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress, Packets: 5, SYNPackets: 1},
				{SrcIP: attacker, DstPort: 443, Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress, Packets: 500, SYNPackets: 500},
			},
		},
	}

	findings, err := det.Evaluate(t.Context(), snap)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	for _, f := range findings {
		for _, src := range f.Sources {
			if src == legitUser {
				t.Fatalf("low-rate legitimate HTTPS user %s must NEVER enter SYN flood ban sources: %+v", legitUser, f.Sources)
			}
		}
	}
}
