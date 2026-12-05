package defaults

import "time"

const (
	// RateLimitTTL is the initial kernel TTL for Level 1 rate-limit rules so temporary
	// throttling clears automatically even if the agent crashes (fail-open).
	RateLimitTTL = 5 * time.Minute

	// TempBanTTL is the initial kernel TTL for Level 2 temporary bans, long enough to
	// stop automated scanners while minimizing impact from transient false positives.
	TempBanTTL = 15 * time.Minute

	// LongBanTTL is the initial kernel TTL for Level 3 repeat offenders.
	LongBanTTL = 2 * time.Hour

	// ShieldModeTTL is the kernel TTL for Level 4 port-scoped shield & XDP signature
	// rules; renewed while attack persists and expires automatically once it subsides.
	ShieldModeTTL = 10 * time.Minute

	// MaxRuleTTL is the absolute hard ceiling enforced by firewall.Guard so no bug or
	// escalation calculation can ever install a permanent rule (Safety Invariant #3).
	MaxRuleTTL = 24 * time.Hour

	// BanRateLimitPerMinute caps new IP bans per minute (Safety Invariant #4) to
	// prevent spoofed-IP floods or detector glitches from filling firewall sets.
	BanRateLimitPerMinute = 60

	// BanRateBurst allows short legitimate multi-source bursts (e.g. small botnet wave)
	// before engaging the spoofed-flood circuit breaker.
	BanRateBurst = 20

	// RepeatOffenderWindow is the lookback duration during which a second offense
	// escalates an IP from Level 2 (TempBan) to Level 3 (LongBan).
	RepeatOffenderWindow = 24 * time.Hour

	// IncidentQuietCloseDuration is how long traffic must remain below threshold
	// before an active/mitigated incident transitions automatically to closed.
	IncidentQuietCloseDuration = 3 * time.Minute

	// OverCapacityLinkUtilization is the fraction of detected NIC link speed (90%)
	// above which Adarga escalates to Level 5 (upstream protection advisory).
	OverCapacityLinkUtilization = 0.90

	// AdminSessionStaleAfter is how long an admin_session whitelist entry may go
	// unseen before Adarga proposes its removal via Discord and CLI confirmation.
	AdminSessionStaleAfter = 30 * 24 * time.Hour

	// SubnetExpansionMinHosts is the minimum number of distinct offending IPv4 /32
	// sources inside the same /24 required (on non-spoofed findings) before Adarga
	// consolidates them into a single /24 ban via firewall.Guard.
	SubnetExpansionMinHosts = 4

	// IPv6MinBanPrefixBits enforces /64 as the minimum IPv6 ban unit so attackers
	// cannot bypass per-IP bans via SLAAC or privacy-extension address rotation.
	IPv6MinBanPrefixBits = 64

	// IPv4ExpansionPrefixBits is the target CIDR size when consolidating multiple
	// distinct non-spoofed IPv4 attackers from the same /24 subnet.
	IPv4ExpansionPrefixBits = 24

	// GameQueryXDPFilterTTL is the short fail-open kernel TTL for narrow XDP
	// connectionless game query filters (A2S_INFO/PLAYER/RULES, FiveM, RakNet Ping).
	GameQueryXDPFilterTTL = 2 * time.Minute

	// GeoShieldDefaultTTL is the default fail-open duration for a 1-click GeoIP/ASN
	// emergency shield activated from the Fleet Hub SOC Dashboard.
	GeoShieldDefaultTTL = 15 * time.Minute

	// GeoShieldMaxTTL bounds operator-activated GeoIP/ASN emergency shield policies
	// so temporary geo restrictions always expire fail-open.
	GeoShieldMaxTTL = 2 * time.Hour

	// GeoShieldBanTTL is the short fail-open kernel ban TTL applied to non-allowed
	// foreign talkers while GeoIP/ASN emergency shield is engaged.
	GeoShieldBanTTL = 5 * time.Minute

	// GeoShieldMinTalkerPPS is the minimum ingress packet rate from a non-allowed
	// foreign IP before GeoShield issues a short fail-open ban (ignoring stray probes).
	GeoShieldMinTalkerPPS uint64 = 10
)
