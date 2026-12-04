package defaults

import "time"

const (
	// BaselineGlobalMinSamples is the minimum number of clean intervals (~15 minutes
	// at 10s cadence) before the global fallback tier reaches usable confidence.
	BaselineGlobalMinSamples = 90

	// BaselineHourlyMinSamples is the minimum samples per hour-of-day slot (~3 days
	// of that hour at 10s cadence) before preferring the 24-slot hourly baseline.
	BaselineHourlyMinSamples = 1080

	// BaselineWeeklyMinSamples is the minimum samples per hour-of-week slot (~3 weeks
	// of that weekday/hour at 10s cadence) before preferring the 168-slot weekly baseline.
	BaselineWeeklyMinSamples = 1080

	// BaselineConfidenceReady is the minimum confidence score [0,1] required before
	// Adarga transitions automatically from pure observation to active mitigation.
	BaselineConfidenceReady = 0.70

	// BaselineEWMAAlpha balances responsiveness to genuine traffic growth against
	// smoothing short-lived bursts (half-life ~13 observations).
	BaselineEWMAAlpha = 0.05

	// BaselineMaxGrowthRatioPerStep caps how fast a single clean observation can pull
	// the baseline upward (15% per step), blocking slow-ramp baseline poisoning attacks.
	BaselineMaxGrowthRatioPerStep = 1.15

	// BaselineAnomalyMADMultiplier sets the initial robust z-score multiplier
	// (median + k * 1.4826 * MAD) before per-service variance adapts it.
	BaselineAnomalyMADMultiplier = 6.0

	// BaselineMADScaleFactor converts raw MAD to a Gaussian-consistent standard
	// deviation estimate (1 / Phi^-1(3/4) ≈ 1.4826).
	BaselineMADScaleFactor = 1.4826

	// BaselineSampleInterval is the cadence at which traffic counters are sampled
	// into the learning engine and anomaly detectors.
	BaselineSampleInterval = 10 * time.Second

	// ReputationHandshakeTrustDelta is the trust increment granted when an IP
	// completes a verified bidirectional TCP (conntrack ASSURED) or game handshake.
	ReputationHandshakeTrustDelta = 1.0

	// ReputationOffensePenalty is subtracted from trust upon confirmed abusive activity.
	ReputationOffensePenalty = 5.0

	// ReputationProvenPlayerThreshold is the minimum trust score required to classify
	// an IP as a proven regular player prioritized during shield mode.
	ReputationProvenPlayerThreshold = 3.0

	// ReputationDecayHalfLife gradually ages stale reputation scores so reassigned
	// residential IPs do not retain outdated trust or penalties indefinitely.
	ReputationDecayHalfLife = 7 * 24 * time.Hour
)
