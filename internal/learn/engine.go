package learn

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
)

// StoreEngine implements Engine with hierarchical seasonal baselines,
// 3-layer baseline poisoning protection, bounded-LRU handshake-only reputation,
// and bbolt persistence.
type StoreEngine struct {
	st  *store.Store
	clk clock.Clock

	mu     sync.RWMutex
	series map[seriesKey]*metricSeries
	rep    lru.Store[netip.Addr, Reputation]
}

// NewEngine constructs a learning Engine and restores any persisted baselines
// and reputations from opts.Store (if non-nil).
func NewEngine(ctx context.Context, opts Options) (*StoreEngine, error) {
	clk := opts.Clock
	if clk == nil {
		clk = clock.NewReal()
	}

	rep, err := lru.New[netip.Addr, Reputation](defaults.MaxReputationEntries, nil)
	if err != nil {
		return nil, fmt.Errorf("create reputation LRU: %w", err)
	}

	eng := &StoreEngine{
		st:     opts.Store,
		clk:    clk,
		series: make(map[seriesKey]*metricSeries),
		rep:    rep,
	}
	if opts.Store != nil {
		if loadErr := eng.Load(ctx); loadErr != nil {
			return nil, loadErr
		}
	}
	return eng, nil
}

// Observe incorporates a clean traffic observation into the hierarchical baseline
// while enforcing Adarga's 3-layer baseline poisoning guard:
//  1. Attack freeze: observations while underAttack == true are never learned.
//  2. Outlier rejection: sudden spikes beyond the mature robust anomaly bound are ignored.
//  3. Slow-ramp cap: upward drift on mature baselines is clamped to BaselineMaxGrowthRatioPerStep.
func (e *StoreEngine) Observe(serviceID string, metric metrics.MetricID, value float64, at time.Time, underAttack bool) {
	if underAttack || serviceID == "" || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return
	}

	key := seriesKey{serviceID: serviceID, metric: metric}

	e.mu.Lock()
	defer e.mu.Unlock()

	ms, exists := e.series[key]
	if !exists {
		if len(e.series) >= maxSeriesStates {
			return
		}
		ms = newMetricSeries()
		e.series[key] = ms
	}

	safeVal, accept := applyPoisoningGuard(ms, serviceID, metric, value, at)
	if !accept {
		return
	}
	ms.add(safeVal, at)
}

func applyPoisoningGuard(ms *metricSeries, serviceID string, metric metrics.MetricID, value float64, at time.Time) (float64, bool) {
	base, ok := ms.query(serviceID, metric, at)
	if !ok || base.Confidence < defaults.BaselineConfidenceReady {
		return value, true
	}

	// Layer 2: reject extreme sudden spikes before they can skew P² or EWMA.
	upper := base.UpperThreshold(defaults.BaselineAnomalyMADMultiplier)
	if upper > 0 && value > upper {
		return 0, false
	}

	// Layer 3: clamp upward step growth to prevent slow-ramp baseline poisoning.
	anchor := math.Max(base.EWMA, base.Median)
	if anchor > 0 {
		maxAllowed := anchor * defaults.BaselineMaxGrowthRatioPerStep
		if value > maxAllowed {
			return maxAllowed, true
		}
	}
	return value, true
}

// Baseline returns the most granular seasonal tier (weekly -> hourly -> global)
// meeting Confidence readiness for (serviceID, metric) at timestamp at.
func (e *StoreEngine) Baseline(serviceID string, metric metrics.MetricID, at time.Time) (Baseline, bool) {
	key := seriesKey{serviceID: serviceID, metric: metric}

	e.mu.RLock()
	ms, ok := e.series[key]
	if !ok {
		e.mu.RUnlock()
		return Baseline{}, false
	}
	res, found := ms.query(serviceID, metric, at)
	e.mu.RUnlock()
	return res, found
}

// Readiness returns the highest baseline confidence [0..1] achieved across all
// metrics tracked for serviceID.
func (e *StoreEngine) Readiness(serviceID string) float64 {
	now := e.clk.Now().UTC()
	e.mu.RLock()
	defer e.mu.RUnlock()

	var best float64
	for key, ms := range e.series {
		if key.serviceID != serviceID {
			continue
		}
		if b, ok := ms.query(serviceID, key.metric, now); ok && b.Confidence > best {
			best = b.Confidence
		}
	}
	return best
}

// TrustedRegularsCount returns how many persisted handshake-verified IPs currently
// qualify as proven regular players/clients in the bounded reputation LRU.
func (e *StoreEngine) TrustedRegularsCount() int {
	if e == nil || e.rep == nil {
		return 0
	}
	count := 0
	e.rep.Range(func(_ netip.Addr, rep Reputation) bool {
		if rep.ProvenPlayer && rep.TrustScore >= defaults.ReputationProvenPlayerThreshold {
			count++
		}
		return true
	})
	return count
}

// RecordHandshake records a verified bidirectional handshake into the bounded
// reputation LRU. Unverified calls (ProofNone) are unconditionally ignored so
// spoofed single-packet floods can NEVER allocate reputation state.
func (e *StoreEngine) RecordHandshake(
	ip netip.Addr,
	_ string,
	_ protocol.ID,
	at time.Time,
	proof HandshakeProof,
) bool {
	if proof != ProofTCPConntrackAssured && proof != ProofGameChallengeComplete {
		return false
	}
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() {
		return false
	}

	utc := at.UTC()
	e.rep.Update(ip, func(cur Reputation, exists bool) Reputation {
		if !exists {
			cur = Reputation{IP: ip, FirstSeen: utc, LastSeen: utc}
		} else {
			cur.TrustScore = decayScore(cur.TrustScore, utc.Sub(cur.LastSeen))
			cur.LastSeen = utc
		}
		cur.TrustScore += defaults.ReputationHandshakeTrustDelta
		cur.ProvenPlayer = cur.OffenseCount == 0 && cur.TrustScore >= defaults.ReputationProvenPlayerThreshold
		return cur
	})
	return true
}

// RecordOffense penalizes an offending IP's trust score and revokes ProvenPlayer status.
func (e *StoreEngine) RecordOffense(ip netip.Addr, at time.Time) {
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() {
		return
	}

	utc := at.UTC()
	e.rep.Update(ip, func(cur Reputation, exists bool) Reputation {
		if !exists {
			cur = Reputation{IP: ip, FirstSeen: utc, LastSeen: utc}
		} else {
			cur.TrustScore = decayScore(cur.TrustScore, utc.Sub(cur.LastSeen))
			cur.LastSeen = utc
		}
		cur.OffenseCount++
		cur.TrustScore -= defaults.ReputationOffensePenalty
		cur.ProvenPlayer = false
		return cur
	})
}

// Reputation returns the time-decayed reputation record for ip, if present in the LRU.
func (e *StoreEngine) Reputation(ip netip.Addr) (Reputation, bool) {
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() {
		return Reputation{}, false
	}

	rec, ok := e.rep.Get(ip)
	if !ok {
		return Reputation{}, false
	}
	now := e.clk.Now().UTC()
	rec.TrustScore = decayScore(rec.TrustScore, now.Sub(rec.LastSeen))
	rec.ProvenPlayer = rec.OffenseCount == 0 && rec.TrustScore >= defaults.ReputationProvenPlayerThreshold
	return rec, true
}

const decayHalfBase = 0.5

func decayScore(score float64, elapsed time.Duration) float64 {
	if elapsed <= 0 || score == 0 {
		return score
	}
	halfLife := defaults.ReputationDecayHalfLife.Seconds()
	if halfLife <= 0 {
		return score
	}
	return score * math.Pow(decayHalfBase, elapsed.Seconds()/halfLife)
}
