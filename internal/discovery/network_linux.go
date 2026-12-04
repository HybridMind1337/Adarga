//go:build linux

package discovery

import (
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

func detectNetwork() (info NetworkInfo, primaryDriver string) {
	if raw, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		info.DNSServers = ParseResolvConf(string(raw))
	}

	defaultLinkIdx, gateways := detectDefaultRoutes()
	info.Gateways = gateways

	links, err := netlink.LinkList()
	if err != nil {
		return info, ""
	}

	hostSeen := make(map[netip.Addr]struct{})
	subnetSeen := make(map[netip.Prefix]struct{})

	for _, link := range links {
		attrs := link.Attrs()
		if attrs == nil {
			continue
		}

		iface := buildInterfaceInfo(link, attrs, defaultLinkIdx)
		if iface.Name == "" {
			continue
		}

		for _, pfx := range iface.Addrs {
			addr := pfx.Addr()
			if _, ok := hostSeen[addr]; !ok {
				hostSeen[addr] = struct{}{}
				info.HostIPs = append(info.HostIPs, addr)
			}
			subnet := pfx.Masked()
			if !iface.IsLoopback {
				if _, ok := subnetSeen[subnet]; !ok {
					subnetSeen[subnet] = struct{}{}
					info.LocalSubnets = append(info.LocalSubnets, subnet)
				}
			}
		}

		if attrs.Index == defaultLinkIdx || (info.PrimaryInterface == "" && iface.IsPublic) {
			info.PrimaryInterface = iface.Name
			primaryDriver = iface.Driver
		}

		info.Interfaces = append(info.Interfaces, iface)
	}

	return info, primaryDriver
}

func buildInterfaceInfo(link netlink.Link, attrs *netlink.LinkAttrs, defaultIdx int) InterfaceInfo {
	isLoopback := (attrs.Flags & net.FlagLoopback) != 0
	isUp := (attrs.Flags & net.FlagUp) != 0
	isBridge := link.Type() == "bridge" || IsContainerBridgeName(attrs.Name)

	iface := InterfaceInfo{
		Name:       attrs.Name,
		Index:      attrs.Index,
		MTU:        attrs.MTU,
		SpeedMbps:  readNICSpeedMbps(attrs.Name),
		Driver:     readNICDriver(attrs.Name),
		IsUp:       isUp,
		IsLoopback: isLoopback,
		IsBridge:   isBridge,
	}

	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return iface
	}

	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		addr = netx.NormalizeAddr(addr)
		ones, _ := a.Mask.Size()
		pfx := netip.PrefixFrom(addr, ones)
		iface.Addrs = append(iface.Addrs, pfx)

		if !isLoopback && !isBridge && !netx.IsLoopbackOrPrivate(addr) {
			iface.IsPublic = true
		}
	}

	if attrs.Index == defaultIdx && !isLoopback && !isBridge {
		iface.IsPublic = true
	}

	return iface
}

func detectDefaultRoutes() (int, []netip.Addr) {
	var (
		primaryIdx int
		gateways   []netip.Addr
		seen       = make(map[netip.Addr]struct{})
	)

	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteList(nil, family)
		if err != nil {
			continue
		}
		for i := range routes {
			r := &routes[i]
			if !isDefaultRoute(r) {
				continue
			}
			if primaryIdx == 0 && r.LinkIndex > 0 {
				primaryIdx = r.LinkIndex
			}
			if len(r.Gw) == 0 {
				continue
			}
			if gw, ok := netip.AddrFromSlice(r.Gw); ok {
				gw = netx.NormalizeAddr(gw)
				if _, dup := seen[gw]; !dup {
					seen[gw] = struct{}{}
					gateways = append(gateways, gw)
				}
			}
		}
	}

	return primaryIdx, gateways
}

func isDefaultRoute(r *netlink.Route) bool {
	if r.Dst == nil {
		return true
	}
	ones, _ := r.Dst.Mask.Size()
	return ones == 0
}

func readNICSpeedMbps(iface string) int64 {
	raw, err := os.ReadFile(filepath.Clean(path.Join("/sys/class/net", iface, "speed")))
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || v <= 0 {
		return 0
	}

	return v
}
