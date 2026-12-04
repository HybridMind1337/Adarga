// Package learn implements Adarga's adaptive per-service baseline engine with
// hierarchical seasonal fallback (global -> 24 hourly -> 168 hour-of-week),
// O(1)-memory P² quantiles and streaming MAD, baseline poisoning protection,
// and handshake-only bounded-LRU IP reputation.
package learn

import (
	"fmt"
	"math"
	"net/netip"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
)

// BaselineTier identifies which seasonal granularity answered a Baseline query.
type BaselineTier uint8

const (
	TierGlobal BaselineTier = iota + 1
	TierHourly
	TierWeekly
)

// String returns the canonical tier name.
func (t BaselineTier) String() string {
	switch t {
	case TierGlobal:
		return "global"
	case TierHourly:
		return "hourly_24"
	case TierWeekly:
		return "weekly_168"
	default:
		return fmt.Sprintf("tier(%d)", uint8(t))
	}
}

// Baseline holds the learned traffic distribution for one (service, metric)
// at the most granular seasonal tier meeting Confidence readiness.
type Baseline struct {
	ServiceID  string           `json:"service_id"`
	Metric     metrics.MetricID `json:"metric"`
	Tier       BaselineTier     `json:"tier"`
	Median     float64          `json:"median"`
	P95        float64          `json:"p95"`
	P99        float64          `json:"p99"`
	MAD        float64          `json:"mad"` // streaming P² approximation over |x - currentMedian|
	EWMA       float64          `json:"ewma"`
	Samples    uint64           `json:"samples"`
	Confidence float64          `json:"confidence"`
}

// UpperThreshold computes the adaptive anomaly upper bound
// max(Median + k * 1.4826 * MAD, P99) using defaults.BaselineAnomalyMADMultiplier.
func (b Baseline) UpperThreshold(madMultiplier float64) float64 {
	if madMultiplier <= 0 {
		madMultiplier = defaults.BaselineAnomalyMADMultiplier
	}
	robust := b.Median + madMultiplier*defaults.BaselineMADScaleFactor*b.MAD
	return math.Max(robust, b.P99)
}

// HandshakeProof proves that a bidirectional handshake genuinely completed
// before creating or updating an IP reputation record (anti-OOM against spoofed UDP).
type HandshakeProof uint8

const (
	ProofNone HandshakeProof = iota
	ProofTCPConntrackAssured
	ProofGameChallengeComplete
)

// Reputation tracks bounded-LRU trust and offense history for IPs that have
// completed proven bidirectional handshakes.
type Reputation struct {
	IP           netip.Addr `json:"ip"`
	TrustScore   float64    `json:"trust_score"`
	FirstSeen    time.Time  `json:"first_seen"`
	LastSeen     time.Time  `json:"last_seen"`
	OffenseCount uint32     `json:"offense_count"`
	ProvenPlayer bool       `json:"proven_player"`
}

// Options configures the learning Engine.
type Options struct {
	Store *store.Store
	Clock clock.Clock
}

// Engine is the contract consumed by detectors, response, and persistence.
type Engine interface {
	Observe(serviceID string, metric metrics.MetricID, value float64, at time.Time, underAttack bool)
	Baseline(serviceID string, metric metrics.MetricID, at time.Time) (Baseline, bool)
	Reputation(ip netip.Addr) (Reputation, bool)
	RecordHandshake(ip netip.Addr, serviceID string, proto protocol.ID, at time.Time, proof HandshakeProof) bool
	RecordOffense(ip netip.Addr, at time.Time)
	Readiness(serviceID string) float64
}
