package host

import (
	"fmt"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	smtpPortPlain      = 25
	smtpPortSMTPS      = 465
	smtpPortSubmission = 587
)

// EvaluateEgressSMTP inspects outbound traffic metrics for abnormal SMTP
// (ports 25, 465, 587) packet bursts indicating a compromised mail-spamming VPS.
func (d *IntegrityDetector) EvaluateEgressSMTP(traffic metrics.Snapshot, at time.Time) []detect.Finding {
	var smtpPPS float64
	var hotPort uint16
	for _, pr := range traffic.Ports {
		if pr.Key.Direction != protocol.DirectionEgress || pr.Key.Transport != protocol.TransportTCP {
			continue
		}
		if pr.Key.DstPort == smtpPortPlain || pr.Key.DstPort == smtpPortSMTPS || pr.Key.DstPort == smtpPortSubmission {
			smtpPPS += pr.PPS
			if hotPort == 0 {
				hotPort = pr.Key.DstPort
			}
		}
	}
	if smtpPPS < defaults.EgressSMTPFloorPPS {
		return nil
	}
	return []detect.Finding{{
		Detector:  d.Name(),
		Category:  detect.CategoryEgressAbuse,
		Severity:  detect.SeverityCritical,
		ServiceID: fmt.Sprintf("egress:smtp:%d", hotPort),
		DstPort:   hotPort,
		Transport: protocol.TransportTCP,
		Direction: protocol.DirectionEgress,
		Evidence: detect.Evidence{
			Metric:     metrics.MetricPPS,
			Observed:   smtpPPS,
			Threshold:  defaults.EgressSMTPFloorPPS,
			Confidence: 1.0,
			Summary:    fmt.Sprintf("possible compromised VPS outbound SMTP spam burst: %.1f pps on port %d", smtpPPS, hotPort),
		},
		Timestamp: at,
	}}
}

// EvaluateEgressScan inspects outbound port activity for a compromised host
// probing many distinct remote destination ports in a single metrics window.
func (d *IntegrityDetector) EvaluateEgressScan(traffic metrics.Snapshot, at time.Time) []detect.Finding {
	distinctPorts := make(map[uint16]struct{})
	for _, pr := range traffic.Ports {
		if pr.Key.Direction != protocol.DirectionEgress || pr.PPS <= 0 {
			continue
		}
		distinctPorts[pr.Key.DstPort] = struct{}{}
	}
	if len(distinctPorts) < defaults.EgressScanDistinctTargetsThreshold {
		return nil
	}
	return []detect.Finding{{
		Detector:  d.Name(),
		Category:  detect.CategoryEgressAbuse,
		Severity:  detect.SeverityCritical,
		ServiceID: "egress:scan",
		Direction: protocol.DirectionEgress,
		Evidence: detect.Evidence{
			Metric:     metrics.MetricPPS,
			Observed:   float64(len(distinctPorts)),
			Threshold:  defaults.EgressScanDistinctTargetsThreshold,
			Confidence: 1.0,
			Summary:    fmt.Sprintf("possible compromised VPS outbound port scan: %d distinct destination ports contacted", len(distinctPorts)),
		},
		Timestamp: at,
	}}
}
