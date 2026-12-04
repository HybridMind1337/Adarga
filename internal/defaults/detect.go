package defaults

import "time"

const (
	// SignatureMinAttackSamples is the minimum sampled attack packets required before
	// attempting statistical XDP signature extraction, avoiding noisy small-sample rules.
	SignatureMinAttackSamples = 20

	// SignatureByteConsistency is the minimum fraction (90%) of attack samples that
	// must share an identical payload byte at an offset to include it in a PayloadMatch.
	SignatureByteConsistency = 0.90

	// SignatureMinAttackRecall requires an extracted XDPFilter to match at least 80%
	// of observed attack samples before being accepted for kernel installation.
	SignatureMinAttackRecall = 0.80

	// SignatureMaxBaselineFPR caps false-positive matches against clean baseline
	// traffic at 1%, ensuring legitimate players/users are not dropped by XDP signatures.
	SignatureMaxBaselineFPR = 0.01

	// MinVolumetricFloorPPS prevents low-traffic hosts from firing false volumetric
	// alerts on minor background noise before substantial traffic volume occurs.
	MinVolumetricFloorPPS = 500.0

	// MinSYNFloodFloorPPS is the minimum per-port TCP SYN/sec required alongside
	// baseline deviation and high SYN/ACK imbalance to declare a SYN flood.
	MinSYNFloodFloorPPS = 150.0

	// SYNFloodMinSYNAckRatio flags TCP SYN floods when SYNs exceed ACKs by >= 3x.
	SYNFloodMinSYNAckRatio = 3.0

	// MinUDPFloodFloorPPS is the minimum per-port UDP packets/sec required alongside
	// baseline deviation to declare a UDP flood.
	MinUDPFloodFloorPPS = 300.0

	// MinICMPFloodFloorPPS is the minimum ICMP packets/sec required to declare an ICMP flood.
	MinICMPFloodFloorPPS = 100.0

	// MinEgressAbuseFloorPPS is the minimum outbound packets/sec required alongside
	// baseline deviation to flag a potentially compromised VPS launching outbound floods.
	MinEgressAbuseFloorPPS = 500.0

	// MinGameQueryFloorPPS is the minimum connectionless game query rate (A2S/SLP)
	// required to trigger a game-query flood finding.
	MinGameQueryFloorPPS = 100.0

	// PortScanDistinctPortsThreshold is the number of distinct destination ports a
	// single remote source must probe within PortScanWindow to be flagged as scanning.
	PortScanDistinctPortsThreshold = 15

	// PortScanWindow is the sliding lookback window for per-source port scan tracking.
	PortScanWindow = 60 * time.Second

	// ConntrackCriticalRatio escalates conntrack exhaustion from Warning (80%) to Critical (92%).
	ConntrackCriticalRatio = 0.92

	// SpoofedUniqueSourceRatio marks a flood as spoofed when the ratio of unique
	// top-talker IPs to total observed packets indicates dispersed single-packet sources.
	SpoofedSinglePacketMaxAvg = 3.0

	// SpoofedMinUniqueSources is the minimum distinct offending sources needed before
	// classifying a flood as likely spoofed based on low packets-per-source.
	SpoofedMinUniqueSources = 12
)
