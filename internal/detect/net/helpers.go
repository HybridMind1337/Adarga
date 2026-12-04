// Package net implements L3/L4 volumetric, SYN/UDP/ICMP flood, game-protocol
// query flood, conntrack exhaustion, port-scan, and egress abuse detectors.
package net

import (
	"math"
	"net/netip"
	"slices"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	criticalMultiplier = 2.0
	mbpsToBitsPerSec   = 1_000_000.0
	percentScale       = 100.0
)

type thresholdCheck struct {
	triggered  bool
	severity   detect.Severity
	baseline   float64
	mad        float64
	threshold  float64
	confidence float64
}

// evalBaselineThreshold compares observed against the seasonal baseline (when available)
// with a safe absolute floor to prevent alerts on normal host/game traffic.
// During cold-start learning (snap.Baseline != nil but no mature baseline yet),
// Confidence is set to 0.0 so respond.Engine stays strictly in LevelObserve until
// normal traffic (e.g. full CS 1.6 servers) has been learned.
func evalBaselineThreshold(
	snap detect.Snapshot,
	serviceID string,
	metric metrics.MetricID,
	observed float64,
	floor float64,
) thresholdCheck {
	res := thresholdCheck{threshold: floor, confidence: 1.0}
	if snap.Baseline != nil {
		if b, ok := snap.Baseline.Baseline(serviceID, metric, snap.At); ok {
			res.baseline = b.Median
			res.mad = b.MAD
			res.confidence = b.Confidence
			res.threshold = math.Max(b.UpperThreshold(defaults.BaselineAnomalyMADMultiplier), floor)
		} else {
			res.confidence = 0.0
		}
	}

	if observed <= res.threshold {
		return res
	}
	res.triggered = true
	res.severity = detect.SeverityWarning
	if observed >= res.threshold*criticalMultiplier {
		res.severity = detect.SeverityCritical
	}
	return res
}

// topSourcesFor returns up to defaults.MaxFindingSources offending source IPs
// matching (direction, transport, dstPort) along with whether the traffic pattern
// indicates spoofed/dispersed sources. When minPerIPPackets > 0, sources below
// that single-IP threshold (e.g. legitimate 100Hz CS 1.6 players) are never flagged.
func topSourcesFor(
	snap detect.Snapshot,
	dir protocol.Direction,
	tr protocol.Transport,
	dstPort uint16,
	minPerIPPackets uint64,
) (sources []netip.Addr, spoofed bool) {
	seen := make(map[netip.Addr]struct{}, defaults.MaxFindingSources)
	var totalPkts uint64
	uniqueCount := 0

	for _, t := range snap.Traffic.TopTalkers {
		if t.Direction != dir {
			continue
		}
		if tr != protocol.TransportAny && t.Transport != tr {
			continue
		}
		if dstPort > 0 && t.DstPort != dstPort {
			continue
		}
		if !t.SrcIP.IsValid() || isLocalSelfIP(t.SrcIP, snap.Inventory) {
			continue
		}
		totalPkts += t.Packets
		if _, dup := seen[t.SrcIP]; !dup {
			seen[t.SrcIP] = struct{}{}
			uniqueCount++
			if len(sources) < defaults.MaxFindingSources && (minPerIPPackets == 0 || t.Packets >= minPerIPPackets) {
				sources = append(sources, t.SrcIP)
			}
		}
	}

	if uniqueCount >= defaults.SpoofedMinUniqueSources && totalPkts > 0 {
		avgPerSource := float64(totalPkts) / float64(uniqueCount)
		if avgPerSource <= defaults.SpoofedSinglePacketMaxAvg {
			spoofed = true
		}
	}
	return sources, spoofed
}

// isGameUDPPort reports whether dstPort belongs to a discovered game UDP server
// (GoldSrc, Source, FiveM, RakNet) or standard Valve HLDS/SRCDS port ranges.
func isGameUDPPort(inv discovery.Inventory, dstPort uint16) bool {
	const (
		valvePortMin = 27000
		valvePortMax = 27200
		fiveMPortMin = 30100
		fiveMPortMax = 30200
		rakNetMin    = 19132
		rakNetMax    = 19133
	)
	for i := range inv.Services {
		svc := &inv.Services[i]
		if svc.Transport == protocol.TransportUDP && svc.Port == dstPort {
			if svc.Protocol == protocol.ProtocolGoldSrc || svc.Protocol == protocol.ProtocolSource {
				return true
			}
		}
	}
	return (dstPort >= valvePortMin && dstPort <= valvePortMax) ||
		(dstPort >= fiveMPortMin && dstPort <= fiveMPortMax) ||
		(dstPort >= rakNetMin && dstPort <= rakNetMax)
}

// isLocalSelfIP excludes loopback and Adarga's own host interface IPs so active
// discovery probes never trigger self-inflicted port-scan or anomaly alerts.
func isLocalSelfIP(ip netip.Addr, inv discovery.Inventory) bool {
	return ip.IsLoopback() || slices.Contains(inv.Network.HostIPs, ip)
}
