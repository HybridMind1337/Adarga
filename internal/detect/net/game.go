package net

import (
	"context"
	"fmt"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const minGameSamplesForRatio = 5

func init() {
	detect.Register(func() detect.Detector { return NewGameQueryDetector() })
}

// GameQueryDetector detects protocol-aware game floods on discovered GoldSrc,
// Source Engine (A2S_INFO/A2S_PLAYER/A2S_RULES query floods), and Minecraft
// (Server List Ping status floods) while leaving normal gameplay untouched.
type GameQueryDetector struct{}

// NewGameQueryDetector constructs a GameQueryDetector.
func NewGameQueryDetector() *GameQueryDetector { return &GameQueryDetector{} }

func (d *GameQueryDetector) Name() string              { return "net_game_query" }
func (d *GameQueryDetector) Category() detect.Category { return detect.CategoryGameQuery }

func (d *GameQueryDetector) Evaluate(_ context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	var findings []detect.Finding

	portRates := make(map[metrics.PortKey]metrics.PortRate, len(snap.Traffic.Ports))
	for _, pr := range snap.Traffic.Ports {
		portRates[pr.Key] = pr
	}

	checkedUDPPorts := make(map[uint16]struct{})
	for _, svc := range snap.Inventory.Services {
		switch svc.Protocol {
		case protocol.ProtocolGoldSrc, protocol.ProtocolSource, protocol.ProtocolCS2:
			checkedUDPPorts[svc.Port] = struct{}{}
			if f, ok := d.evalValveService(snap, portRates, svc.Port, svc.Protocol); ok {
				findings = append(findings, f)
			}
		case protocol.ProtocolMinecraft:
			if svc.Transport == protocol.TransportTCP {
				if f, ok := d.evalMinecraftService(snap, portRates, svc.Port); ok {
					findings = append(findings, f)
				}
			}
		case protocol.ProtocolUnknown, protocol.ProtocolHTTP, protocol.ProtocolHTTPS,
			protocol.ProtocolSSH, protocol.ProtocolSMTP, protocol.ProtocolRust,
			protocol.ProtocolWoW, protocol.ProtocolFiveM, protocol.ProtocolGameGeneric:
			continue
		}
	}

	// Zero-config detection of FiveM, RakNet (Bedrock/Rust), and WireGuard handshake floods
	// on any active ingress UDP port without requiring prior static configuration.
	for key, pr := range portRates {
		if key.Direction != protocol.DirectionIngress || key.Transport != protocol.TransportUDP || pr.PPS < defaults.MinGameQueryFloorPPS {
			continue
		}
		if _, already := checkedUDPPorts[key.DstPort]; already {
			continue
		}
		if f, ok := d.evalExtendedUDPPort(snap, pr); ok {
			findings = append(findings, f)
		}
	}

	return findings, nil
}

func (d *GameQueryDetector) evalExtendedUDPPort(snap detect.Snapshot, pr metrics.PortRate) (detect.Finding, bool) {
	const udpHeaderBytes = 28
	total := 0
	counts := make(map[string]int)
	for i := range snap.Samples {
		s := snap.Samples[i]
		if s.Direction != protocol.DirectionIngress || s.Transport != protocol.TransportUDP || s.DstPort != pr.Key.DstPort {
			continue
		}
		total++
		var l4Len uint16
		if s.Length > udpHeaderBytes {
			l4Len = s.Length - udpHeaderBytes
		}
		if label := protocol.ClassifyUDPQuery(s.Payload[:s.PayloadLen], l4Len); label != "" {
			counts[label]++
		}
	}
	if total < minGameSamplesForRatio || len(counts) == 0 {
		return detect.Finding{}, false
	}

	var topLabel string
	var topCount int
	for lbl, cnt := range counts {
		if cnt > topCount {
			topLabel, topCount = lbl, cnt
		}
	}
	estQPS := pr.PPS * (float64(topCount) / float64(total))
	svcID := fmt.Sprintf("udp:%d", pr.Key.DstPort)
	chk := evalBaselineThreshold(snap, svcID, metrics.MetricGameQueryPPS, estQPS, defaults.MinGameQueryFloorPPS)
	if !chk.triggered {
		return detect.Finding{}, false
	}

	sources, spoofed := topSourcesFor(snap, protocol.DirectionIngress, protocol.TransportUDP, pr.Key.DstPort, uint64(defaults.MinSingleIPFloodPPS))
	return detect.Finding{
		Detector:  d.Name(),
		Category:  detect.CategoryGameQuery,
		Severity:  chk.severity,
		ServiceID: svcID,
		DstPort:   pr.Key.DstPort,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources:   sources,
		Spoofed:   spoofed,
		Evidence: detect.Evidence{
			Metric:      metrics.MetricGameQueryPPS,
			Observed:    estQPS,
			Baseline:    chk.baseline,
			BaselineMAD: chk.mad,
			Threshold:   chk.threshold,
			Confidence:  chk.confidence,
			Summary:     fmt.Sprintf("%s UDP query/handshake flood on UDP:%d: ~%.0f pps (%d/%d sampled)", topLabel, pr.Key.DstPort, estQPS, topCount, total),
		},
		Timestamp: snap.At,
	}, true
}

func (d *GameQueryDetector) evalValveService(
	snap detect.Snapshot,
	rates map[metrics.PortKey]metrics.PortRate,
	port uint16,
	proto protocol.ID,
) (detect.Finding, bool) {
	pr, ok := rates[metrics.PortKey{DstPort: port, Transport: protocol.TransportUDP, Direction: protocol.DirectionIngress}]
	if !ok || pr.PPS < defaults.MinGameQueryFloorPPS {
		return detect.Finding{}, false
	}

	total, queries := 0, 0
	for i := range snap.Samples {
		s := snap.Samples[i]
		if s.Direction != protocol.DirectionIngress || s.Transport != protocol.TransportUDP || s.DstPort != port {
			continue
		}
		total++
		if isValveQuerySample(&s) {
			queries++
		}
	}
	if total < minGameSamplesForRatio || queries == 0 {
		return detect.Finding{}, false
	}

	estQueryPPS := pr.PPS * (float64(queries) / float64(total))
	svcID := fmt.Sprintf("udp:%d", port)
	chk := evalBaselineThreshold(snap, svcID, metrics.MetricGameQueryPPS, estQueryPPS, defaults.MinGameQueryFloorPPS)
	if !chk.triggered {
		return detect.Finding{}, false
	}

	sources, spoofed := topSourcesFor(snap, protocol.DirectionIngress, protocol.TransportUDP, port, uint64(defaults.MinSingleIPFloodPPS))
	return detect.Finding{
		Detector:  d.Name(),
		Category:  detect.CategoryGameQuery,
		Severity:  chk.severity,
		ServiceID: svcID,
		DstPort:   port,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources:   sources,
		Spoofed:   spoofed,
		Evidence: detect.Evidence{
			Metric:      metrics.MetricGameQueryPPS,
			Observed:    estQueryPPS,
			Baseline:    chk.baseline,
			BaselineMAD: chk.mad,
			Threshold:   chk.threshold,
			Confidence:  chk.confidence,
			Summary:     fmt.Sprintf("%s A2S query flood on UDP:%d: ~%.0f qps (%d/%d sampled packets are connectionless queries)", proto, port, estQueryPPS, queries, total),
		},
		Timestamp: snap.At,
	}, true
}

func (d *GameQueryDetector) evalMinecraftService(
	snap detect.Snapshot,
	rates map[metrics.PortKey]metrics.PortRate,
	port uint16,
) (detect.Finding, bool) {
	pr, ok := rates[metrics.PortKey{DstPort: port, Transport: protocol.TransportTCP, Direction: protocol.DirectionIngress}]
	if !ok || pr.SYNPPS < defaults.MinSYNFloodGameFloorPPS {
		return detect.Finding{}, false
	}

	svcID := fmt.Sprintf("tcp:%d", port)
	chk := evalBaselineThreshold(snap, svcID, metrics.MetricGameQueryPPS, pr.SYNPPS, defaults.MinSYNFloodGameFloorPPS)
	if !chk.triggered {
		return detect.Finding{}, false
	}

	sources, spoofed := topSourcesFor(snap, protocol.DirectionIngress, protocol.TransportTCP, port, uint64(defaults.MinSingleIPSYNFloodPPS))
	return detect.Finding{
		Detector:  d.Name(),
		Category:  detect.CategoryGameQuery,
		Severity:  chk.severity,
		ServiceID: svcID,
		DstPort:   port,
		Transport: protocol.TransportTCP,
		Direction: protocol.DirectionIngress,
		Sources:   sources,
		Spoofed:   spoofed,
		Evidence: detect.Evidence{
			Metric:      metrics.MetricGameQueryPPS,
			Observed:    pr.SYNPPS,
			Baseline:    chk.baseline,
			BaselineMAD: chk.mad,
			Threshold:   chk.threshold,
			Confidence:  chk.confidence,
			Summary:     fmt.Sprintf("Minecraft handshake/SLP flood on TCP:%d: %.0f conn/s", port, pr.SYNPPS),
		},
		Timestamp: snap.At,
	}, true
}

func isValveQuerySample(s *capture.PacketSample) bool {
	if s.PayloadLen < protocol.ValveHeaderLen {
		return false
	}
	payload := s.Payload[:s.PayloadLen]
	if !protocol.HasValveConnectionlessHeader(payload) {
		return false
	}
	switch payload[4] {
	case protocol.A2SInfoRequestHeader, protocol.A2SPlayerRequestHeader, protocol.A2SRulesRequestHeader:
		return true
	default:
		return false
	}
}
