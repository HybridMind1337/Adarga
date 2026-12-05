package net

import (
	"context"
	"fmt"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	ampPortDNS       = 53
	ampPortNTP       = 123
	ampPortCLDAP     = 389
	ampPortSSDP      = 1900
	ampPortMemcached = 11211
	ampMinRatio      = 0.50
)

func init() {
	detect.Register(func() detect.Detector { return NewUDPFloodDetector() })
	detect.Register(func() detect.Detector { return NewICMPFloodDetector() })
}

// UDPFloodDetector detects per-port UDP floods and reflection/amplification attacks.
type UDPFloodDetector struct{}

// NewUDPFloodDetector constructs a UDPFloodDetector.
func NewUDPFloodDetector() *UDPFloodDetector { return &UDPFloodDetector{} }

func (d *UDPFloodDetector) Name() string              { return "net_udp_flood" }
func (d *UDPFloodDetector) Category() detect.Category { return detect.CategoryUDPFlood }

func (d *UDPFloodDetector) Evaluate(_ context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	var findings []detect.Finding
	profile := discovery.SummarizeWorkloads(snap.Inventory)

	for _, pr := range snap.Traffic.Ports {
		if pr.Key.Direction != protocol.DirectionIngress || pr.Key.Transport != protocol.TransportUDP {
			continue
		}
		svcID := fmt.Sprintf("udp:%d", pr.Key.DstPort)
		gamePort := profile.IsGameUDPPort(pr.Key.DstPort)
		amplified := hasAmplificationReflectors(snap, pr.Key.DstPort)
		floor := profile.UDPPortFloor(pr.Key.DstPort)
		if amplified {
			floor = defaults.MinUDPFloodFloorPPS
		}
		chk := evalBaselineThreshold(snap, svcID, metrics.MetricUDPPPS, pr.PPS, floor)
		if !chk.triggered {
			continue
		}

		sources, spoofed := topSourcesFor(snap, protocol.DirectionIngress, protocol.TransportUDP, pr.Key.DstPort, uint64(defaults.MinSingleIPFloodPPS))
		if amplified || (gamePort && len(sources) == 0) {
			spoofed = true
		}

		summary := fmt.Sprintf("UDP flood on port %d: %.0f pps (threshold %.0f pps)", pr.Key.DstPort, pr.PPS, chk.threshold)
		if amplified {
			summary = fmt.Sprintf("UDP amplification flood on port %d: %.0f pps (reflector source ports detected)", pr.Key.DstPort, pr.PPS)
		}

		findings = append(findings, detect.Finding{
			Detector:  d.Name(),
			Category:  detect.CategoryUDPFlood,
			Severity:  chk.severity,
			ServiceID: svcID,
			DstPort:   pr.Key.DstPort,
			Transport: protocol.TransportUDP,
			Direction: protocol.DirectionIngress,
			Sources:   sources,
			Spoofed:   spoofed,
			Evidence: detect.Evidence{
				Metric:      metrics.MetricUDPPPS,
				Observed:    pr.PPS,
				Baseline:    chk.baseline,
				BaselineMAD: chk.mad,
				Threshold:   chk.threshold,
				Confidence:  chk.confidence,
				Summary:     summary,
			},
			Timestamp: snap.At,
		})
	}

	return findings, nil
}

func hasAmplificationReflectors(snap detect.Snapshot, dstPort uint16) bool {
	total := 0
	amp := 0
	for i := range snap.Samples {
		s := snap.Samples[i]
		if s.Direction != protocol.DirectionIngress || s.Transport != protocol.TransportUDP || s.DstPort != dstPort {
			continue
		}
		total++
		switch s.SrcPort {
		case ampPortDNS, ampPortNTP, ampPortCLDAP, ampPortSSDP, ampPortMemcached:
			amp++
		}
	}
	return total >= 5 && float64(amp)/float64(total) >= ampMinRatio
}

// ICMPFloodDetector detects host-wide ICMP echo/unreachable floods.
type ICMPFloodDetector struct{}

// NewICMPFloodDetector constructs an ICMPFloodDetector.
func NewICMPFloodDetector() *ICMPFloodDetector { return &ICMPFloodDetector{} }

func (d *ICMPFloodDetector) Name() string              { return "net_icmp_flood" }
func (d *ICMPFloodDetector) Category() detect.Category { return detect.CategoryICMPFlood }

func (d *ICMPFloodDetector) Evaluate(_ context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	chk := evalBaselineThreshold(snap, "host", metrics.MetricICMPPPS, snap.Traffic.ICMPPPS, defaults.MinICMPFloodFloorPPS)
	if !chk.triggered {
		return nil, nil
	}

	sources, spoofed := topSourcesFor(snap, protocol.DirectionIngress, protocol.TransportICMP, 0, uint64(defaults.MinSingleIPFloodPPS))
	return []detect.Finding{{
		Detector:  d.Name(),
		Category:  detect.CategoryICMPFlood,
		Severity:  chk.severity,
		ServiceID: "host:icmp",
		Transport: protocol.TransportICMP,
		Direction: protocol.DirectionIngress,
		Sources:   sources,
		Spoofed:   spoofed,
		Evidence: detect.Evidence{
			Metric:      metrics.MetricICMPPPS,
			Observed:    snap.Traffic.ICMPPPS,
			Baseline:    chk.baseline,
			BaselineMAD: chk.mad,
			Threshold:   chk.threshold,
			Confidence:  chk.confidence,
			Summary:     fmt.Sprintf("ICMP flood: %.0f pps (threshold %.0f pps)", snap.Traffic.ICMPPPS, chk.threshold),
		},
		Timestamp: snap.At,
	}}, nil
}
