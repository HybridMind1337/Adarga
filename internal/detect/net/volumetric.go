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

func init() {
	detect.Register(func() detect.Detector { return NewVolumetricDetector() })
}

// VolumetricDetector detects host-wide ingress PPS/BPS anomalies, uplink
// saturation (Level 5 over-capacity), and abnormal outbound egress floods.
type VolumetricDetector struct{}

// NewVolumetricDetector constructs a VolumetricDetector.
func NewVolumetricDetector() *VolumetricDetector { return &VolumetricDetector{} }

func (d *VolumetricDetector) Name() string              { return "net_volumetric" }
func (d *VolumetricDetector) Category() detect.Category { return detect.CategoryVolumetric }

func (d *VolumetricDetector) Evaluate(_ context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	var findings []detect.Finding
	profile := discovery.SummarizeWorkloads(snap.Inventory)

	if f, ok := d.checkOverCapacity(snap); ok {
		findings = append(findings, f)
	}
	if f, ok := d.checkIngressVolumetric(snap, profile.VolumetricFloorPPS); ok {
		findings = append(findings, f)
	}
	if f, ok := d.checkEgressAbuse(snap, profile.EgressFloorPPS); ok {
		findings = append(findings, f)
	}
	return findings, nil
}

func (d *VolumetricDetector) checkOverCapacity(snap detect.Snapshot) (detect.Finding, bool) {
	speedMbps := primaryLinkSpeedMbps(snap.Inventory)
	if speedMbps <= 0 {
		return detect.Finding{}, false
	}
	capBPS := float64(speedMbps) * mbpsToBitsPerSec
	overThresh := capBPS * defaults.OverCapacityLinkUtilization
	if snap.Traffic.IngressBPS < overThresh {
		return detect.Finding{}, false
	}
	return detect.Finding{
		Detector:  d.Name(),
		Category:  detect.CategoryOverCapacity,
		Severity:  detect.SeverityCritical,
		ServiceID: "host",
		Direction: protocol.DirectionIngress,
		Spoofed:   true,
		Evidence: detect.Evidence{
			Metric:     metrics.MetricBPS,
			Observed:   snap.Traffic.IngressBPS,
			Threshold:  overThresh,
			Confidence: 1.0,
			Summary: fmt.Sprintf("uplink saturated: %.1f Mbps >= %.0f%% of %d Mbps NIC capacity; upstream mitigation recommended",
				snap.Traffic.IngressBPS/mbpsToBitsPerSec, defaults.OverCapacityLinkUtilization*percentScale, speedMbps),
		},
		Timestamp: snap.At,
	}, true
}

func (d *VolumetricDetector) checkIngressVolumetric(snap detect.Snapshot, floorPPS float64) (detect.Finding, bool) {
	chk := evalBaselineThreshold(snap, "host", metrics.MetricPPS, snap.Traffic.IngressPPS, floorPPS)
	if !chk.triggered {
		return detect.Finding{}, false
	}
	sources, spoofed := topSourcesFor(snap, protocol.DirectionIngress, protocol.TransportAny, 0, uint64(defaults.MinSingleIPFloodPPS))
	return detect.Finding{
		Detector:  d.Name(),
		Category:  detect.CategoryVolumetric,
		Severity:  chk.severity,
		ServiceID: "host",
		Direction: protocol.DirectionIngress,
		Sources:   sources,
		Spoofed:   spoofed,
		Evidence: detect.Evidence{
			Metric:      metrics.MetricPPS,
			Observed:    snap.Traffic.IngressPPS,
			Baseline:    chk.baseline,
			BaselineMAD: chk.mad,
			Threshold:   chk.threshold,
			Confidence:  chk.confidence,
			Summary:     fmt.Sprintf("ingress volumetric spike: %.0f pps (threshold %.0f pps)", snap.Traffic.IngressPPS, chk.threshold),
		},
		Timestamp: snap.At,
	}, true
}

func (d *VolumetricDetector) checkEgressAbuse(snap detect.Snapshot, floorPPS float64) (detect.Finding, bool) {
	chk := evalBaselineThreshold(snap, "host:egress", metrics.MetricPPS, snap.Traffic.EgressPPS, floorPPS)
	if !chk.triggered {
		return detect.Finding{}, false
	}
	targets, _ := topSourcesFor(snap, protocol.DirectionEgress, protocol.TransportAny, 0, uint64(defaults.MinSingleIPFloodPPS))
	return detect.Finding{
		Detector:  d.Name(),
		Category:  detect.CategoryEgressAbuse,
		Severity:  chk.severity,
		ServiceID: "host:egress",
		Direction: protocol.DirectionEgress,
		Sources:   targets,
		Evidence: detect.Evidence{
			Metric:      metrics.MetricPPS,
			Observed:    snap.Traffic.EgressPPS,
			Baseline:    chk.baseline,
			BaselineMAD: chk.mad,
			Threshold:   chk.threshold,
			Confidence:  chk.confidence,
			Summary:     fmt.Sprintf("abnormal outbound egress flood: %.0f pps (threshold %.0f pps)", snap.Traffic.EgressPPS, chk.threshold),
		},
		Timestamp: snap.At,
	}, true
}

func primaryLinkSpeedMbps(inv discovery.Inventory) int64 {
	for _, iface := range inv.Network.Interfaces {
		if iface.Name == inv.Network.PrimaryInterface && iface.SpeedMbps > 0 {
			return iface.SpeedMbps
		}
	}
	for _, iface := range inv.Network.Interfaces {
		if iface.IsPublic && iface.SpeedMbps > 0 {
			return iface.SpeedMbps
		}
	}
	return 0
}
