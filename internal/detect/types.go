// Package detect defines the Detector contract, typed attack categories,
// explainable Finding structures, and self-registering detector factory registry.
package detect

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/learn"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

// Severity classifies finding urgency for escalation and Discord channel routing.
type Severity uint8

const (
	SeverityInfo Severity = iota + 1
	SeverityWarning
	SeverityCritical
)

// String returns the canonical severity label.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityWarning:
		return "warning"
	case SeverityCritical:
		return "critical"
	default:
		return fmt.Sprintf("severity(%d)", uint8(s))
	}
}

// MarshalText serializes Severity as text.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText decodes Severity from text.
func (s *Severity) UnmarshalText(text []byte) error {
	switch string(text) {
	case "info":
		*s = SeverityInfo
	case "warning":
		*s = SeverityWarning
	case "critical":
		*s = SeverityCritical
	default:
		return fmt.Errorf("unknown severity %q", string(text))
	}
	return nil
}

// Category classifies the attack or abuse vector without raw string literals.
type Category uint8

const (
	CategoryVolumetric Category = iota + 1
	CategorySYNFlood
	CategoryUDPFlood
	CategoryICMPFlood
	CategoryGameQuery
	CategoryConntrack
	CategoryPortScan
	CategorySSHBrute
	CategoryWebBrute
	CategoryL7Flood
	CategoryEgressAbuse
	CategoryHostCompromise
	CategoryOverCapacity
)

// String returns the canonical category label.
func (c Category) String() string {
	switch c {
	case CategoryVolumetric:
		return "volumetric"
	case CategorySYNFlood:
		return "syn_flood"
	case CategoryUDPFlood:
		return "udp_flood"
	case CategoryICMPFlood:
		return "icmp_flood"
	case CategoryGameQuery:
		return "game_query"
	case CategoryConntrack:
		return "conntrack"
	case CategoryPortScan:
		return "port_scan"
	case CategorySSHBrute:
		return "ssh_brute"
	case CategoryWebBrute:
		return "web_brute"
	case CategoryL7Flood:
		return "l7_flood"
	case CategoryEgressAbuse:
		return "egress_abuse"
	case CategoryHostCompromise:
		return "host_compromise"
	case CategoryOverCapacity:
		return "over_capacity"
	default:
		return fmt.Sprintf("category(%d)", uint8(c))
	}
}

// MarshalText serializes Category as text.
func (c Category) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// UnmarshalText decodes Category from its canonical label.
func (c *Category) UnmarshalText(text []byte) error {
	switch string(text) {
	case "volumetric":
		*c = CategoryVolumetric
	case "syn_flood":
		*c = CategorySYNFlood
	case "udp_flood":
		*c = CategoryUDPFlood
	case "icmp_flood":
		*c = CategoryICMPFlood
	case "game_query":
		*c = CategoryGameQuery
	case "conntrack":
		*c = CategoryConntrack
	case "port_scan":
		*c = CategoryPortScan
	case "ssh_brute":
		*c = CategorySSHBrute
	case "web_brute":
		*c = CategoryWebBrute
	case "l7_flood":
		*c = CategoryL7Flood
	case "egress_abuse":
		*c = CategoryEgressAbuse
	case "host_compromise":
		*c = CategoryHostCompromise
	case "over_capacity":
		*c = CategoryOverCapacity
	default:
		return fmt.Errorf("unknown category %q", string(text))
	}
	return nil
}

// Evidence captures the quantitative basis for every Finding and Decision (Safety Rule #6).
type Evidence struct {
	Metric      metrics.MetricID `json:"metric"`
	Observed    float64          `json:"observed"`
	Baseline    float64          `json:"baseline"`
	BaselineMAD float64          `json:"baseline_mad"`
	Threshold   float64          `json:"threshold"`
	Confidence  float64          `json:"confidence"`
	Summary     string           `json:"summary"`
}

// Finding represents a single explainable anomaly emitted by a Detector.
type Finding struct {
	Detector  string             `json:"detector"`
	Category  Category           `json:"category"`
	Severity  Severity           `json:"severity"`
	ServiceID string             `json:"service_id"`
	DstPort   uint16             `json:"dst_port"`
	Transport protocol.Transport `json:"transport"`
	Direction protocol.Direction `json:"direction"`
	Sources   []netip.Addr       `json:"sources,omitempty"` // capped top-N (defaults.MaxFindingSources)
	Spoofed   bool               `json:"spoofed"`
	Evidence  Evidence           `json:"evidence"`
	Timestamp time.Time          `json:"timestamp"`
}

// Snapshot carries normalized telemetry evaluated by detectors on each tick.
type Snapshot struct {
	At        time.Time
	Traffic   metrics.Snapshot
	Samples   []capture.PacketSample
	Inventory discovery.Inventory
	Conntrack learn.ConntrackStats
	Baseline  learn.Engine
}

// Detector evaluates a telemetry Snapshot and emits zero or more Findings.
type Detector interface {
	Name() string
	Category() Category
	Evaluate(ctx context.Context, snap Snapshot) ([]Finding, error)
}

// Factory constructs a Detector instance from injected dependencies.
type Factory func() Detector

var (
	factoriesMu sync.RWMutex
	factories   []Factory
)

// Register adds a stateless detector factory to the package registry.
func Register(f Factory) {
	if f == nil {
		return
	}
	factoriesMu.Lock()
	defer factoriesMu.Unlock()
	factories = append(factories, f)
}

// Factories returns a copy of all registered detector factories.
func Factories() []Factory {
	factoriesMu.RLock()
	defer factoriesMu.RUnlock()
	out := make([]Factory, len(factories))
	copy(out, factories)
	return out
}
