package net

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	tcpFlagSYN       = 0x02
	tcpFlagACK       = 0x10
	ephemeralPortMin = 32768
)

func init() {
	detect.Register(func() detect.Detector { return NewConntrackDetector() })
	detect.Register(func() detect.Detector { return NewPortScanDetector() })
}

// ConntrackDetector monitors kernel nf_conntrack table utilization and alerts
// before conntrack exhaustion drops legitimate TCP/NAT connections.
type ConntrackDetector struct{}

// NewConntrackDetector constructs a ConntrackDetector.
func NewConntrackDetector() *ConntrackDetector { return &ConntrackDetector{} }

func (d *ConntrackDetector) Name() string              { return "net_conntrack" }
func (d *ConntrackDetector) Category() detect.Category { return detect.CategoryConntrack }

func (d *ConntrackDetector) Evaluate(_ context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	if snap.Conntrack.Max == 0 || snap.Conntrack.Ratio < defaults.ConntrackExhaustionRatio {
		return nil, nil
	}

	sev := detect.SeverityWarning
	if snap.Conntrack.Ratio >= defaults.ConntrackCriticalRatio {
		sev = detect.SeverityCritical
	}

	return []detect.Finding{{
		Detector:  d.Name(),
		Category:  detect.CategoryConntrack,
		Severity:  sev,
		ServiceID: "host:conntrack",
		Direction: protocol.DirectionIngress,
		Spoofed:   true,
		Evidence: detect.Evidence{
			Metric:     metrics.MetricConntrackRatio,
			Observed:   snap.Conntrack.Ratio,
			Threshold:  defaults.ConntrackExhaustionRatio,
			Confidence: 1.0,
			Summary: fmt.Sprintf("conntrack table at %.1f%% (%d/%d entries)",
				snap.Conntrack.Ratio*percentScale, snap.Conntrack.Count, snap.Conntrack.Max),
		},
		Timestamp: snap.At,
	}}, nil
}

type scanRecord struct {
	windowStart time.Time
	ports       map[uint16]struct{}
}

// PortScanDetector tracks distinct destination ports probed per remote source IP
// inside a bounded LRU, excluding loopback/host self-probes and ProvenPlayers.
type PortScanDetector struct {
	mu      sync.Mutex
	sources lru.Store[netip.Addr, scanRecord]
}

// NewPortScanDetector constructs a bounded-memory PortScanDetector.
func NewPortScanDetector() *PortScanDetector {
	store, _ := lru.New[netip.Addr, scanRecord](defaults.MaxKeyedRateLimitEntries, nil) //nolint:errcheck // Constant capacity > 0.
	return &PortScanDetector{sources: store}
}

func (d *PortScanDetector) Name() string              { return "net_port_scan" }
func (d *PortScanDetector) Category() detect.Category { return detect.CategoryPortScan }

func (d *PortScanDetector) Evaluate(_ context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	flagged := d.collectFlaggedScanners(snap)
	if len(flagged) == 0 {
		return nil, nil
	}

	scanners := make([]netip.Addr, 0, min(len(flagged), defaults.MaxFindingSources))
	maxPorts := 0
	for ip, cnt := range flagged {
		if cnt > maxPorts {
			maxPorts = cnt
		}
		if len(scanners) < defaults.MaxFindingSources {
			scanners = append(scanners, ip)
		}
	}

	return []detect.Finding{{
		Detector:  d.Name(),
		Category:  detect.CategoryPortScan,
		Severity:  detect.SeverityWarning,
		ServiceID: "host:scan",
		Direction: protocol.DirectionIngress,
		Sources:   scanners,
		Spoofed:   false,
		Evidence: detect.Evidence{
			Metric:     metrics.MetricPPS,
			Observed:   float64(maxPorts),
			Threshold:  defaults.PortScanDistinctPortsThreshold,
			Confidence: 1.0,
			Summary:    fmt.Sprintf("port scan detected from %d source(s) (up to %d distinct ports in %s)", len(flagged), maxPorts, defaults.PortScanWindow),
		},
		Timestamp: snap.At,
	}}, nil
}

func (d *PortScanDetector) collectFlaggedScanners(snap detect.Snapshot) map[netip.Addr]int {
	d.mu.Lock()
	defer d.mu.Unlock()

	prof := discovery.SummarizeWorkloads(snap.Inventory)
	flagged := make(map[netip.Addr]int)
	for i := range snap.Samples {
		s := snap.Samples[i]
		if !isScanCandidate(s, snap, prof) {
			continue
		}
		rec := d.sources.Update(s.SrcIP, func(cur scanRecord, exists bool) scanRecord {
			if !exists || snap.At.Sub(cur.windowStart) > defaults.PortScanWindow {
				return scanRecord{
					windowStart: snap.At,
					ports:       map[uint16]struct{}{s.DstPort: {}},
				}
			}
			cur.ports[s.DstPort] = struct{}{}
			return cur
		})
		if len(rec.ports) >= defaults.PortScanDistinctPortsThreshold {
			flagged[s.SrcIP] = len(rec.ports)
		}
	}
	return flagged
}

func isScanCandidate(s capture.PacketSample, snap detect.Snapshot, prof discovery.WorkloadProfile) bool {
	if s.Direction != protocol.DirectionIngress || s.DstPort == 0 || !s.SrcIP.IsValid() {
		return false
	}
	if isLocalSelfIP(s.SrcIP, snap.Inventory) {
		return false
	}
	if s.Transport == protocol.TransportTCP && ((s.TCPFlags&tcpFlagSYN) == 0 || (s.TCPFlags&tcpFlagACK) != 0) {
		return false
	}
	// Ignore inbound UDP replies arriving on ephemeral local client ports (e.g. DNS
	// 1.1.1.1/8.8.8.8, NTP, Discord voice, Steam Master) unless that port is an
	// actual listening game/service port, and ignore server-browser pings across
	// discovered multiplayer game ports hosted on this VPS.
	if s.Transport == protocol.TransportUDP {
		if prof.IsGameUDPPort(s.DstPort) {
			return false
		}
		if s.DstPort >= ephemeralPortMin {
			return false
		}
	}
	if s.Transport == protocol.TransportTCP && prof.IsGameTCPPort(s.DstPort) {
		return false
	}
	if snap.Baseline != nil {
		if rep, ok := snap.Baseline.Reputation(s.SrcIP); ok && rep.ProvenPlayer {
			return false
		}
	}
	return true
}
