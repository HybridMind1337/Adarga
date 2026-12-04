package net

import (
	"context"
	"fmt"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func init() {
	detect.Register(func() detect.Detector { return NewSYNFloodDetector() })
}

// SYNFloodDetector identifies per-port TCP SYN floods using baseline SYN rate
// deviation combined with SYN-to-ACK completion imbalance.
type SYNFloodDetector struct{}

// NewSYNFloodDetector constructs a SYNFloodDetector.
func NewSYNFloodDetector() *SYNFloodDetector { return &SYNFloodDetector{} }

func (d *SYNFloodDetector) Name() string              { return "net_syn_flood" }
func (d *SYNFloodDetector) Category() detect.Category { return detect.CategorySYNFlood }

func (d *SYNFloodDetector) Evaluate(_ context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	var findings []detect.Finding

	for _, pr := range snap.Traffic.Ports {
		if pr.Key.Direction != protocol.DirectionIngress || pr.Key.Transport != protocol.TransportTCP {
			continue
		}
		if pr.SYNPPS < defaults.MinSYNFloodFloorPPS {
			continue
		}
		synAckRatio := pr.SYNPPS / (pr.ACKPPS + 1.0)
		if synAckRatio < defaults.SYNFloodMinSYNAckRatio {
			continue
		}

		svcID := fmt.Sprintf("tcp:%d", pr.Key.DstPort)
		chk := evalBaselineThreshold(snap, svcID, metrics.MetricSYNPPS, pr.SYNPPS, defaults.MinSYNFloodFloorPPS)
		if !chk.triggered {
			continue
		}

		sources, spoofed := topSourcesFor(snap, protocol.DirectionIngress, protocol.TransportTCP, pr.Key.DstPort, 0)
		findings = append(findings, detect.Finding{
			Detector:  d.Name(),
			Category:  detect.CategorySYNFlood,
			Severity:  chk.severity,
			ServiceID: svcID,
			DstPort:   pr.Key.DstPort,
			Transport: protocol.TransportTCP,
			Direction: protocol.DirectionIngress,
			Sources:   sources,
			Spoofed:   spoofed,
			Evidence: detect.Evidence{
				Metric:      metrics.MetricSYNPPS,
				Observed:    pr.SYNPPS,
				Baseline:    chk.baseline,
				BaselineMAD: chk.mad,
				Threshold:   chk.threshold,
				Confidence:  chk.confidence,
				Summary:     fmt.Sprintf("TCP SYN flood on port %d: %.0f syn/s (SYN/ACK ratio %.1fx)", pr.Key.DstPort, pr.SYNPPS, synAckRatio),
			},
			Timestamp: snap.At,
		})
	}

	return findings, nil
}
