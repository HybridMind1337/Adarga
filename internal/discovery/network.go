package discovery

import (
	"net/netip"
	"strings"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

// ParseResolvConf extracts unique normalized nameserver IPs from /etc/resolv.conf content.
func ParseResolvConf(content string) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	var servers []netip.Addr

	for line := range strings.SplitSeq(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}

		addr, err := netx.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		servers = append(servers, addr)
	}

	return servers
}

// IsContainerBridgeName reports whether an interface name belongs to Docker,
// Pterodactyl Wings, or local container virtual bridges.
func IsContainerBridgeName(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"docker", "br-", "pterodactyl", "veth", "virbr", "cni", "flannel", "podman"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}

	return false
}
