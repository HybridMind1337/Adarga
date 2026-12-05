package defaults

import "time"

const (
	// SpamhausDropV4URL is Spamhaus's unified IPv4 DROP feed (includes former eDROP
	// allocations merged in April 2024) in official JSON format.
	SpamhausDropV4URL = "https://www.spamhaus.org/drop/drop_v4.json"

	// SpamhausDropV6URL is Spamhaus's official IPv6 DROP feed in JSON format.
	SpamhausDropV6URL = "https://www.spamhaus.org/drop/drop_v6.json"

	// FireHOLLevel1URL provides high-confidence malicious IPv4 networks suitable for
	// automated reputation scoring with low false-positive rates.
	FireHOLLevel1URL = "https://iplists.firehol.org/files/firehol_level1.netset"

	// TorExitListURL provides active Tor exit node addresses used strictly as a
	// contextual flag (never an automatic ban on its own).
	TorExitListURL = "https://check.torproject.org/torbulkexitlist"

	// IntelRefreshInterval updates cached threat-intelligence feeds every 6 hours,
	// respecting upstream rate limits while keeping lists fresh.
	IntelRefreshInterval = 6 * time.Hour

	// IntelMinValidEntries guards against poisoned or truncated upstream responses
	// (e.g. an HTML error page returning HTTP 200) wiping a valid cached feed.
	IntelMinValidEntries = 10

	// MinIntelTalkerPPS is the minimum ingress packet rate required before an IP
	// matching Spamhaus DROP or FireHOL level1 triggers automatic mitigation,
	// avoiding alert noise from single-packet background internet scans.
	MinIntelTalkerPPS uint64 = 50
)

// BogonPrefixes returns standard IANA unroutable IPv4/IPv6 bogon CIDR blocks
// (RFC 1918, RFC 6598, RFC 5737, multicast, etc.) as a fresh slice so callers
// cannot mutate package state.
func BogonPrefixes() []string {
	return []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"::ffff:0:0/96",
		"100::/64",
		"2001:db8::/32",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	}
}
