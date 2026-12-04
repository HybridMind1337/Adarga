//go:build linux

package firewall

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestPrefixIntervalElements(t *testing.T) {
	t.Parallel()

	t.Run("ipv4_cidr_24", func(t *testing.T) {
		t.Parallel()
		elems := prefixIntervalElements(netip.MustParsePrefix("198.51.100.7/24"), 10*time.Minute)
		if len(elems) != 2 {
			t.Fatalf("len(elems) = %d, want 2", len(elems))
		}
		if got := netip.AddrFrom4([4]byte(elems[0].Key)); got != netip.MustParseAddr("198.51.100.0") {
			t.Fatalf("start = %s, want 198.51.100.0", got)
		}
		if elems[0].Timeout != 10*time.Minute {
			t.Fatalf("timeout = %v, want 10m", elems[0].Timeout)
		}
		if !elems[1].IntervalEnd {
			t.Fatal("second element must be IntervalEnd")
		}
		if got := netip.AddrFrom4([4]byte(elems[1].Key)); got != netip.MustParseAddr("198.51.101.0") {
			t.Fatalf("end = %s, want 198.51.101.0", got)
		}
	})

	t.Run("ipv4_max_address_no_overflow", func(t *testing.T) {
		t.Parallel()
		elems := prefixIntervalElements(netip.MustParsePrefix("255.255.255.255/32"), time.Minute)
		if len(elems) != 1 {
			t.Fatalf("max IPv4 prefix should produce 1 open-ended element, got %d", len(elems))
		}
	})

	t.Run("ipv6_cidr_64", func(t *testing.T) {
		t.Parallel()
		elems := prefixIntervalElements(netip.MustParsePrefix("2001:db8:abcd::42/64"), 5*time.Minute)
		if len(elems) != 2 {
			t.Fatalf("len(elems) = %d, want 2", len(elems))
		}
		start, ok := netip.AddrFromSlice(elems[0].Key)
		if !ok || start != netip.MustParseAddr("2001:db8:abcd::") {
			t.Fatalf("v6 start = %v, want 2001:db8:abcd::", start)
		}
		end, ok := netip.AddrFromSlice(elems[1].Key)
		if !ok || end != netip.MustParseAddr("2001:db8:abcd:1::") {
			t.Fatalf("v6 end = %v, want 2001:db8:abcd:1::", end)
		}
	})
}

func TestBuildL4MatchExprs(t *testing.T) {
	t.Parallel()

	tcpWithPort := buildL4MatchExprs(protocol.TransportTCP, 27015)
	if len(tcpWithPort) != 4 {
		t.Fatalf("TCP+port exprs len = %d, want 4", len(tcpWithPort))
	}

	icmpOnly := buildL4MatchExprs(protocol.TransportICMP, 0)
	if len(icmpOnly) != 2 {
		t.Fatalf("ICMP exprs len = %d, want 2", len(icmpOnly))
	}
}

func TestIPTablesEncodingHelpers(t *testing.T) {
	t.Parallel()

	rule := Rule{
		ID:        "rl-1",
		Action:    ActionRateLimit,
		Direction: protocol.DirectionIngress,
		Prefix:    netip.MustParsePrefix("203.0.113.55/24"),
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		RatePPS:   500,
		Burst:     1000,
		TTL:       20 * time.Minute,
	}

	spec := rateLimitRuleSpec(rule)
	for _, want := range []string{"-p", "udp", "--dport", "27015", "500/sec", "1000", "DROP"} {
		if !slices.Contains(spec, want) {
			t.Fatalf("rateLimitRuleSpec missing %q in %v", want, spec)
		}
	}

	entry := prefixToIPSetEntry(rule.Prefix, rule.TTL)
	if entry.CIDR != 24 || entry.Timeout == nil || *entry.Timeout != 1200 {
		t.Fatalf("unexpected ipset entry: cidr=%d timeout=%v", entry.CIDR, entry.Timeout)
	}
	if entry.IP.String() != "203.0.113.0" {
		t.Fatalf("expected masked network IP 203.0.113.0, got %s", entry.IP)
	}

	if got := ipsetNameFor(rule); got != ipsetInV4 {
		t.Fatalf("ingress v4 set = %s, want %s", got, ipsetInV4)
	}
	rule.Direction = protocol.DirectionEgress
	rule.Prefix = netip.MustParsePrefix("2001:db8::/48")
	if got := ipsetNameFor(rule); got != ipsetOutV6 {
		t.Fatalf("egress v6 set = %s, want %s", got, ipsetOutV6)
	}
}

func TestCoalescePrefixesAndSynProxyExprs(t *testing.T) {
	t.Parallel()

	prefixes := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("172.17.0.0/16"),
		netip.MustParsePrefix("172.17.0.1/32"),
		netip.MustParsePrefix("203.0.113.10/32"),
		netip.MustParsePrefix("203.0.113.11/32"),
		netip.MustParsePrefix("2001:db8::/64"),
	}

	v4 := coalescePrefixes(prefixes, true)
	if len(v4) != 3 {
		t.Fatalf("coalesced v4 count = %d, want 3 (%+v)", len(v4), v4)
	}
	if v4[2].start != netip.MustParseAddr("203.0.113.10") || v4[2].end != netip.MustParseAddr("203.0.113.11") {
		t.Fatalf("adjacent /32s should merge, got %+v", v4[2])
	}

	notrack := buildSynNotrackExprs(25565)
	if len(notrack) == 0 {
		t.Fatal("buildSynNotrackExprs returned empty slice")
	}
	sp, dropInv := buildSynProxyFilterExprs(25565)
	if len(sp) == 0 || len(dropInv) == 0 {
		t.Fatalf("synproxy filter exprs empty: sp=%d drop=%d", len(sp), len(dropInv))
	}
}
