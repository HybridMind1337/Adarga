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

	// MinVolumetricFloorPPS prevents normal busy game/web hosts (e.g. full 32-slot
	// CS 1.6 servers generating 3k-10k PPS) from firing false volumetric alerts.
	MinVolumetricFloorPPS = 15000.0

	// MinSYNFloodFloorPPS is the minimum per-port TCP SYN/sec required alongside
	// baseline deviation and high SYN/ACK imbalance to declare a SYN flood.
	MinSYNFloodFloorPPS = 300.0

	// MinSYNFloodGameFloorPPS is the elevated TCP SYN/sec floor for discovered
	// TCP game servers (Minecraft Java, World of Warcraft Auth/World, Pterodactyl)
	// so mass player reconnects after map/server restarts never trigger false SYN bans.
	MinSYNFloodGameFloorPPS = 1000.0

	// SYNFloodMinSYNAckRatio flags TCP SYN floods when SYNs exceed ACKs by >= 3x.
	SYNFloodMinSYNAckRatio = 3.0

	// SYNFloodGameMinSYNAckRatio requires a stronger 5x SYN/ACK imbalance on TCP
	// game ports because legitimate reconnect waves complete handshakes quickly.
	SYNFloodGameMinSYNAckRatio = 5.0

	// MinUDPFloodFloorPPS is the minimum per-port UDP packets/sec required alongside
	// baseline deviation to declare a UDP flood on non-game ports.
	MinUDPFloodFloorPPS = 8000.0

	// MinUDPGamePortFloodFloorPPS is the high floor required before flagging generic
	// UDP floods on discovered game server ports (GoldSrc/Source/FiveM/RakNet),
	// ensuring full 32-slot 100Hz gameplay (3k-5k PPS) never triggers false positives.
	MinUDPGamePortFloodFloorPPS = 20000.0

	// MinSingleIPFloodPPS is the minimum per-source PPS required before listing an
	// individual IP as a volumetric/UDP/egress offender. Legitimate 100Hz CS 1.6
	// players send ~100-125 PPS max, so they can never be falsely banned.
	MinSingleIPFloodPPS = 300.0

	// MinSingleIPSYNFloodPPS is the minimum per-source PPS required before listing
	// an individual IP during a TCP SYN flood so normal HTTPS/Minecraft/WoW users
	// opening 1-5 connections are never swept into SYN flood ban lists.
	MinSingleIPSYNFloodPPS = 40.0

	// WebL7DistributedMinPerIPReq is the minimum requests/minute a single IP must
	// personally send before being included as an individual ban target inside a
	// distributed URL or User-Agent L7 flood (prevents banning 6-req/min Chrome users).
	WebL7DistributedMinPerIPReq = 60

	// MinICMPFloodFloorPPS is the minimum ICMP packets/sec required to declare an ICMP flood.
	MinICMPFloodFloorPPS = 250.0

	// MinEgressAbuseFloorPPS is the minimum outbound packets/sec required alongside
	// baseline deviation to flag a potentially compromised VPS launching outbound floods.
	MinEgressAbuseFloorPPS = 15000.0

	// MinGameQueryFloorPPS is the minimum connectionless game query rate (A2S/SLP)
	// required to trigger a game-query flood finding.
	MinGameQueryFloorPPS = 300.0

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

	// SSHBruteMaxFailures is the failed authentication threshold per IP within
	// SSHBruteWindow before triggering a confirmed SSH brute-force finding.
	SSHBruteMaxFailures = 8

	// SSHBruteWindow is the sliding lookback window for SSH failed login tracking.
	SSHBruteWindow = 5 * time.Minute

	// WebBruteMaxFailures is the failed login/auth HTTP status threshold (401/403/429
	// or repeated login POSTs) per IP within WebBruteWindow.
	WebBruteMaxFailures = 15

	// WebBruteWindow is the sliding lookback window for web login brute-force tracking.
	WebBruteWindow = 2 * time.Minute

	// WebL7MaxRequestsPerMin is the fallback single-IP HTTP request rate ceiling per
	// minute when no mature per-service baseline exists yet.
	WebL7MaxRequestsPerMin = 180

	// WebL7URLMaxRequestsPerMin is the distributed request ceiling for a single URL
	// path across multiple clients within WebL7Window (catches multi-IP L7 endpoint floods).
	WebL7URLMaxRequestsPerMin = 600

	// WebL7UAMaxRequestsPerMin is the distributed request ceiling for a single User-Agent
	// across multiple clients within WebL7Window (catches botnet L7 floods sharing a UA).
	WebL7UAMaxRequestsPerMin = 600

	// WebL7Window is the sliding lookback window for L7 HTTP flood detection.
	WebL7Window = 1 * time.Minute

	// LogMaxLineBytes caps single log line reads to protect memory against malformed
	// or attacker-crafted multi-megabyte HTTP request lines.
	LogMaxLineBytes = 16 * 1024

	// HostCPUAnomalyPercent is the sustained single-process CPU percentage above which
	// an unrecognized process is flagged as potential cryptominer/compromise activity.
	HostCPUAnomalyPercent = 85.0

	// HostCPUAnomalyConsecutiveTicks requires sustained high CPU across multiple
	// consecutive host-check ticks so brief legitimate compilation/backup spikes are ignored.
	HostCPUAnomalyConsecutiveTicks = 6

	// HostIntegrityInterval controls how frequently full host integrity snapshots
	// (passwd, cron/systemd hashes, SUID scan, critical binary SHA-256, process CPU)
	// are collected during Evaluate ticks, avoiding redundant disk hashing every second.
	HostIntegrityInterval = 30 * time.Second

	// EgressSMTPFloorPPS flags abnormal outbound SMTP (25/465/587) packet bursts
	// indicative of a compromised VPS sending spam.
	EgressSMTPFloorPPS = 30.0

	// EgressScanDistinctTargetsThreshold flags a potentially compromised VPS probing
	// many distinct outbound destination ports/hosts within a single metrics window.
	EgressScanDistinctTargetsThreshold = 25
)
