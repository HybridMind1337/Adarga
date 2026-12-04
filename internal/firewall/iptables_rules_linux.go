//go:build linux

package firewall

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/coreos/go-iptables/iptables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	unixAFInet  = unix.AF_INET
	unixAFInet6 = unix.AF_INET6
)

func ensureIPSets(withV6 bool) error {
	if err := createFamilyIPSets(unix.AF_INET, ipsetAllowV4, ipsetInV4, ipsetOutV4); err != nil {
		return err
	}
	if !withV6 {
		return nil
	}
	return createFamilyIPSets(unix.AF_INET6, ipsetAllowV6, ipsetInV6, ipsetOutV6)
}

func createFamilyIPSets(family uint8, allowName, inName, outName string) error {
	allowOpts := netlink.IpsetCreateOptions{
		MaxElements: ipsetMaxElems,
		Family:      family,
		Replace:     true,
	}
	if err := netlink.IpsetCreate(allowName, "hash:net", allowOpts); err != nil {
		return fmt.Errorf("create allow ipset %s: %w", allowName, err)
	}

	ttl := ipsetDefTTL
	dropOpts := netlink.IpsetCreateOptions{
		Timeout:     &ttl,
		MaxElements: ipsetMaxElems,
		Family:      family,
		Replace:     true,
	}
	for _, name := range []string{inName, outName} {
		if err := netlink.IpsetCreate(name, "hash:net", dropOpts); err != nil {
			return fmt.Errorf("create drop ipset %s: %w", name, err)
		}
	}
	return nil
}

func swapAllowIPSet(target, tmp string, family uint8, prefixes []netip.Prefix, wantV4 bool) error {
	opts := netlink.IpsetCreateOptions{
		MaxElements: ipsetMaxElems,
		Family:      family,
		Replace:     true,
	}
	_ = netlink.IpsetDestroy(tmp) //nolint:errcheck // Clean any stale swap set.
	if err := netlink.IpsetCreate(tmp, "hash:net", opts); err != nil {
		return fmt.Errorf("create temp allow ipset %s: %w", tmp, err)
	}
	defer func() {
		_ = netlink.IpsetDestroy(tmp) //nolint:errcheck // Clean swapped-out old set.
	}()

	for _, p := range prefixes {
		p = netx.CanonicalPrefix(p)
		if !p.IsValid() || p.Bits() == 0 || p.Addr().Is4() != wantV4 {
			continue
		}
		entry := &netlink.IPSetEntry{
			IP:      net.IP(p.Masked().Addr().AsSlice()),
			CIDR:    uint8(p.Bits()), //nolint:gosec // Prefix bits <= 128.
			Replace: true,
		}
		if err := netlink.IpsetAdd(tmp, entry); err != nil {
			return fmt.Errorf("add %s to temp allow ipset %s: %w", p, tmp, err)
		}
	}

	if err := netlink.IpsetSwap(tmp, target); err != nil {
		return fmt.Errorf("swap allow ipset %s: %w", target, err)
	}
	return nil
}

func ensureIPTablesChains(ipt *iptables.IPTables, allowSet, inSet, outSet string) error {
	// 1. raw PREROUTING -> ADARGA_RAW_IN (pre-DNAT ingress for host & containers).
	if err := ensureChain(ipt, iptTableRaw, iptChainRawIn); err != nil {
		return err
	}
	if err := ipt.AppendUnique(iptTableRaw, iptChainRawIn, "-m", "set", "--match-set", allowSet, "src", "-j", "RETURN"); err != nil {
		return fmt.Errorf("append raw allow rule: %w", err)
	}
	if err := ipt.AppendUnique(iptTableRaw, iptChainRawIn, "-m", "set", "--match-set", inSet, "src", "-j", "DROP"); err != nil {
		return fmt.Errorf("append raw ingress drop rule: %w", err)
	}
	if err := ipt.InsertUnique(iptTableRaw, "PREROUTING", 1, "-j", iptChainRawIn); err != nil {
		return fmt.Errorf("hook %s in raw PREROUTING: %w", iptChainRawIn, err)
	}

	// 2. filter FORWARD -> ADARGA_FWD_OUT (container egress) and filter OUTPUT -> ADARGA_OUT (host egress).
	for _, spec := range []struct {
		parent string
		chain  string
	}{
		{"FORWARD", iptChainFwdOut},
		{"OUTPUT", iptChainOut},
	} {
		if err := ensureChain(ipt, iptTableFilter, spec.chain); err != nil {
			return err
		}
		if err := ipt.AppendUnique(iptTableFilter, spec.chain, "-m", "set", "--match-set", allowSet, "dst", "-j", "RETURN"); err != nil {
			return fmt.Errorf("append egress allow rule in %s: %w", spec.chain, err)
		}
		if err := ipt.AppendUnique(iptTableFilter, spec.chain, "-m", "set", "--match-set", outSet, "dst", "-j", "DROP"); err != nil {
			return fmt.Errorf("append egress drop rule in %s: %w", spec.chain, err)
		}
		if err := ipt.InsertUnique(iptTableFilter, spec.parent, 1, "-j", spec.chain); err != nil {
			return fmt.Errorf("hook %s in filter %s: %w", spec.chain, spec.parent, err)
		}
	}

	// 3. filter INPUT/FORWARD -> ADARGA_SYNPROXY_IN / ADARGA_SYNPROXY_FWD (allow src FIRST).
	for _, spec := range []struct {
		parent string
		chain  string
	}{
		{"INPUT", iptChainSynIn},
		{"FORWARD", iptChainSynFwd},
	} {
		if err := ensureChain(ipt, iptTableFilter, spec.chain); err != nil {
			return err
		}
		if err := ipt.AppendUnique(iptTableFilter, spec.chain, "-m", "set", "--match-set", allowSet, "src", "-j", "RETURN"); err != nil {
			return fmt.Errorf("append synproxy allow rule in %s: %w", spec.chain, err)
		}
		if err := ipt.InsertUnique(iptTableFilter, spec.parent, 1, "-j", spec.chain); err != nil {
			return fmt.Errorf("hook %s in filter %s: %w", spec.chain, spec.parent, err)
		}
	}
	return nil
}

func ensureChain(ipt *iptables.IPTables, table, chain string) error {
	exists, err := ipt.ChainExists(table, chain)
	if err != nil {
		return fmt.Errorf("check chain %s/%s: %w", table, chain, err)
	}
	if !exists {
		if err := ipt.NewChain(table, chain); err != nil {
			return fmt.Errorf("create chain %s/%s: %w", table, chain, err)
		}
	}
	return nil
}

func applyIPSetDrop(rule Rule) error {
	setName := ipsetNameFor(rule)
	entry := prefixToIPSetEntry(rule.Prefix, rule.TTL)
	if err := netlink.IpsetAdd(setName, entry); err != nil {
		return fmt.Errorf("ipset add %s to %s: %w", rule.Prefix, setName, err)
	}
	return nil
}

func (b *iptablesBackend) applyIPTablesRateLimit(rule Rule) error {
	spec := rateLimitRuleSpec(rule)
	for _, ipt := range b.iptTargetsForRule(rule) {
		if rule.Direction == protocol.DirectionIngress {
			if err := ipt.AppendUnique(iptTableRaw, iptChainRawIn, spec...); err != nil {
				return fmt.Errorf("append ingress rate-limit rule: %w", err)
			}
			continue
		}
		for _, chain := range []string{iptChainOut, iptChainFwdOut} {
			if err := ipt.AppendUnique(iptTableFilter, chain, spec...); err != nil {
				return fmt.Errorf("append egress rate-limit rule in %s: %w", chain, err)
			}
		}
	}
	return nil
}

func (b *iptablesBackend) removeIPTablesRateLimit(rule Rule) {
	spec := rateLimitRuleSpec(rule)
	for _, ipt := range b.iptTargetsForRule(rule) {
		if rule.Direction == protocol.DirectionIngress {
			_ = ipt.DeleteIfExists(iptTableRaw, iptChainRawIn, spec...) //nolint:errcheck // Idempotent removal.
			continue
		}
		_ = ipt.DeleteIfExists(iptTableFilter, iptChainOut, spec...)    //nolint:errcheck // Idempotent removal.
		_ = ipt.DeleteIfExists(iptTableFilter, iptChainFwdOut, spec...) //nolint:errcheck // Idempotent removal.
	}
}

func (b *iptablesBackend) applyIPTablesSynProxy(rule Rule) error {
	hostPort := strconv.Itoa(int(rule.DstPort))
	fwdPort := hostPort
	if rule.ContainerPort > 0 {
		fwdPort = strconv.Itoa(int(rule.ContainerPort))
	}
	notrack := []string{"-p", "tcp", "--dport", hostPort, "--syn", "-j", "CT", "--notrack"}
	if err := b.ipt4.AppendUnique(iptTableRaw, iptChainRawIn, notrack...); err != nil {
		return fmt.Errorf("append synproxy notrack: %w", err)
	}
	if err := appendSynProxyFilter(b.ipt4, iptChainSynIn, hostPort); err != nil {
		_ = b.ipt4.DeleteIfExists(iptTableRaw, iptChainRawIn, notrack...) //nolint:errcheck // Rollback partial rule.
		return err
	}
	if err := appendSynProxyFilter(b.ipt4, iptChainSynFwd, fwdPort); err != nil {
		b.removeIPTablesSynProxy(rule)
		return err
	}
	return nil
}

func (b *iptablesBackend) removeIPTablesSynProxy(rule Rule) {
	if b.ipt4 == nil {
		return
	}
	hostPort := strconv.Itoa(int(rule.DstPort))
	fwdPort := hostPort
	if rule.ContainerPort > 0 {
		fwdPort = strconv.Itoa(int(rule.ContainerPort))
	}
	_ = b.ipt4.DeleteIfExists(iptTableRaw, iptChainRawIn, "-p", "tcp", "--dport", hostPort, "--syn", "-j", "CT", "--notrack") //nolint:errcheck // Best-effort cleanup.
	deleteSynProxyFilter(b.ipt4, iptChainSynIn, hostPort)
	deleteSynProxyFilter(b.ipt4, iptChainSynFwd, fwdPort)
}

func appendSynProxyFilter(ipt *iptables.IPTables, chain, port string) error {
	sp := []string{
		"-p", "tcp", "--dport", port,
		"-m", "conntrack", "--ctstate", "INVALID,UNTRACKED",
		"-j", "SYNPROXY", "--sack-perm", "--timestamp", "--wscale", iptSynProxyWScale, "--mss", iptSynProxyMSS,
	}
	if err := ipt.AppendUnique(iptTableFilter, chain, sp...); err != nil {
		return fmt.Errorf("append SYNPROXY in %s: %w", chain, err)
	}
	drop := []string{"-p", "tcp", "--dport", port, "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"}
	if err := ipt.AppendUnique(iptTableFilter, chain, drop...); err != nil {
		return fmt.Errorf("append SYNPROXY invalid drop in %s: %w", chain, err)
	}
	return nil
}

func deleteSynProxyFilter(ipt *iptables.IPTables, chain, port string) {
	_ = ipt.DeleteIfExists(iptTableFilter, chain, "-p", "tcp", "--dport", port, //nolint:errcheck // Idempotent cleanup.
		"-m", "conntrack", "--ctstate", "INVALID,UNTRACKED",
		"-j", "SYNPROXY", "--sack-perm", "--timestamp", "--wscale", iptSynProxyWScale, "--mss", iptSynProxyMSS)
	_ = ipt.DeleteIfExists(iptTableFilter, chain, "-p", "tcp", "--dport", port, //nolint:errcheck // Idempotent cleanup.
		"-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP")
}

func (b *iptablesBackend) iptTargetsForRule(rule Rule) []*iptables.IPTables {
	if rule.Prefix.IsValid() {
		if rule.Prefix.Addr().Is6() {
			if b.ipt6 != nil {
				return []*iptables.IPTables{b.ipt6}
			}
			return nil
		}
		if b.ipt4 != nil {
			return []*iptables.IPTables{b.ipt4}
		}
		return nil
	}
	var out []*iptables.IPTables
	if b.ipt4 != nil {
		out = append(out, b.ipt4)
	}
	if b.ipt6 != nil {
		out = append(out, b.ipt6)
	}
	return out
}

func rateLimitRuleSpec(rule Rule) []string {
	var spec []string
	if rule.Prefix.IsValid() {
		if rule.Direction == protocol.DirectionEgress {
			spec = append(spec, "-d", rule.Prefix.Masked().String())
		} else {
			spec = append(spec, "-s", rule.Prefix.Masked().String())
		}
	}
	switch rule.Transport {
	case protocol.TransportTCP:
		spec = append(spec, "-p", "tcp")
	case protocol.TransportUDP:
		spec = append(spec, "-p", "udp")
	case protocol.TransportICMP:
		spec = append(spec, "-p", "icmp")
	default:
		// Match any transport.
	}
	if rule.DstPort > 0 {
		spec = append(spec, "--dport", strconv.Itoa(int(rule.DstPort)))
	}
	spec = append(spec,
		"-m", "hashlimit",
		"--hashlimit-name", "adarga_"+rule.ID,
		"--hashlimit-above", fmt.Sprintf("%d/sec", rule.RatePPS),
		"--hashlimit-burst", strconv.Itoa(int(max(rule.Burst, 1))),
		"--hashlimit-mode", "srcip",
		"-j", "DROP",
	)
	return spec
}

func ipsetNameFor(rule Rule) string {
	isV4 := rule.Prefix.Addr().Is4()
	if rule.Direction == protocol.DirectionEgress {
		if isV4 {
			return ipsetOutV4
		}
		return ipsetOutV6
	}
	if isV4 {
		return ipsetInV4
	}
	return ipsetInV6
}

func prefixToIPSetEntry(pfx netip.Prefix, ttl time.Duration) *netlink.IPSetEntry {
	sec := uint32(max(int64(ttl.Seconds()), 1)) //nolint:gosec // Bounded by MaxRuleTTL (86400s).
	return &netlink.IPSetEntry{
		IP:      net.IP(pfx.Masked().Addr().AsSlice()),
		CIDR:    uint8(pfx.Bits()), //nolint:gosec // Prefix bits <= 128.
		Timeout: &sec,
		Replace: true,
	}
}
