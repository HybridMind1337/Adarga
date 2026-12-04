package discovery

import "strings"

// HasModuleInDep reports whether moduleName (e.g. "ip_set" or "nf_tables") is
// listed in a kernel modules.dep or modules.builtin file.
func HasModuleInDep(content, moduleName string) bool {
	targetUnderscore := moduleName + ".ko"
	targetHyphen := strings.ReplaceAll(moduleName, "_", "-") + ".ko"

	for line := range strings.SplitSeq(content, "\n") {
		left, _, _ := strings.Cut(strings.TrimSpace(line), ":")
		if left == "" {
			continue
		}
		// Match basename with optional compression suffix (.ko, .ko.zst, .ko.xz, .ko.gz).
		idx := strings.LastIndexByte(left, '/')
		base := left
		if idx >= 0 {
			base = left[idx+1:]
		}
		if strings.HasPrefix(base, targetUnderscore) || strings.HasPrefix(base, targetHyphen) {
			return true
		}
	}

	return false
}

// EvaluateFirewallCapabilities selects the safe firewall backend and marks
// ObserveOnly=true with an explicit operator warning when neither nftables nor
// iptables+ipset is available (never silently falling back to non-expiring rules).
func EvaluateFirewallCapabilities(nftOK, iptablesOK, ipsetOK, dockerChains bool) FirewallInfo {
	info := FirewallInfo{
		NFTablesAvailable: nftOK,
		IPTablesAvailable: iptablesOK,
		IPSetAvailable:    ipsetOK,
		DockerChainsFound: dockerChains,
	}

	switch {
	case nftOK:
		info.Recommended = FirewallNFTables
	case iptablesOK && ipsetOK:
		info.Recommended = FirewallIPTablesIPSet
	case iptablesOK && !ipsetOK:
		info.Recommended = FirewallNone
		info.ObserveOnly = true
		info.Warnings = append(info.Warnings,
			"observe-only mode: nftables unavailable and kernel ip_set support is missing; iptables fallback requires ipset for fail-open kernel TTLs")
	default:
		info.Recommended = FirewallNone
		info.ObserveOnly = true
		info.Warnings = append(info.Warnings,
			"observe-only mode: neither nftables nor iptables+ipset is available on this host")
	}

	return info
}
