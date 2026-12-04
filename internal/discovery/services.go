package discovery

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/hybridmind1337/adarga/internal/discovery/probe"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	tcpStateEstablishedHex = "01"
	tcpStateListenHex      = "0A"
	procNetMinFields       = 10
	procNetLocalIdx        = 1
	procNetRemoteIdx       = 2
	procNetStateIdx        = 3
	procNetInodeIdx        = 9
	hexBase                = 16
	ipv4HexBytes           = 4
	ipv6HexBytes           = 16
	ipv6Words              = 4
	ipv6WordBytes          = 4
	maxConcurrentProbes    = 8
)

// ProcOwner maps a Linux socket inode to its owning process metadata.
type ProcOwner struct {
	PID  int
	Comm string
}

// RawSocket represents a parsed kernel socket row from /proc/net/{tcp,tcp6,udp,udp6}.
type RawSocket struct {
	LocalAddr  netip.Addr
	LocalPort  uint16
	RemoteAddr netip.Addr
	RemotePort uint16
	StateHex   string
	Transport  protocol.Transport
	Inode      uint64
}

// FormatServiceID creates a deterministic stable identifier for a discovered service.
func FormatServiceID(transport protocol.Transport, port uint16) string {
	return fmt.Sprintf("%s:%d", transport.String(), port)
}

// ProbeTargetAddr resolves a listening bind address (e.g. 0.0.0.0 or ::) into
// a concrete loopback endpoint suitable for local active protocol probing.
func ProbeTargetAddr(bind netip.Addr, port uint16) netip.AddrPort {
	if !bind.IsValid() || bind.IsUnspecified() {
		if bind.Is6() {
			return netip.AddrPortFrom(netip.MustParseAddr("::1"), port)
		}
		return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	}

	return netip.AddrPortFrom(bind, port)
}

// ParseProcNetSockets parses Linux /proc/net/{tcp,tcp6,udp,udp6} text content
// into normalized RawSocket rows (unmapping IPv4-in-IPv6 addresses).
func ParseProcNetSockets(content string, transport protocol.Transport, tcpOnlyListen bool) []RawSocket {
	var out []RawSocket
	first := true

	for line := range strings.SplitSeq(content, "\n") {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < procNetMinFields {
			continue
		}
		stateHex := strings.ToUpper(fields[procNetStateIdx])
		if tcpOnlyListen && stateHex != tcpStateListenHex {
			continue
		}
		localAddr, localPort, ok := ParseProcHexAddrPort(fields[procNetLocalIdx])
		if !ok || localPort == 0 {
			continue
		}
		remoteAddr, remotePort, _ := ParseProcHexAddrPort(fields[procNetRemoteIdx])
		inode, inodeErr := strconv.ParseUint(fields[procNetInodeIdx], 10, 64)
		if inodeErr != nil {
			inode = 0
		}

		out = append(out, RawSocket{
			LocalAddr:  localAddr,
			LocalPort:  localPort,
			RemoteAddr: remoteAddr,
			RemotePort: remotePort,
			StateHex:   stateHex,
			Transport:  transport,
			Inode:      inode,
		})
	}

	return out
}

// ParseProcHexAddrPort decodes a Linux /proc/net hex "<ip>:<port>" field.
func ParseProcHexAddrPort(raw string) (addr netip.Addr, port uint16, ok bool) {
	ipHex, portHex, found := strings.Cut(raw, ":")
	if !found {
		return netip.Addr{}, 0, false
	}
	p64, err := strconv.ParseUint(portHex, hexBase, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}

	b, err := hex.DecodeString(ipHex)
	if err != nil {
		return netip.Addr{}, 0, false
	}

	switch len(b) {
	case ipv4HexBytes:
		var ip [ipv4HexBytes]byte
		binary.BigEndian.PutUint32(ip[:], binary.LittleEndian.Uint32(b))
		return netip.AddrFrom4(ip), uint16(p64), true
	case ipv6HexBytes:
		var ip [ipv6HexBytes]byte
		for word := range ipv6Words {
			off := word * ipv6WordBytes
			v := binary.LittleEndian.Uint32(b[off : off+ipv6WordBytes])
			binary.BigEndian.PutUint32(ip[off:off+ipv6WordBytes], v)
		}
		return netx.NormalizeAddr(netip.AddrFrom16(ip)), uint16(p64), true
	default:
		return netip.Addr{}, 0, false
	}
}

// CollectServices deduplicates listening sockets (preferring specific IP binds
// over wildcard binds when both exist), attaches process metadata, and probes
// newly discovered services once using cache.
func CollectServices(
	ctx context.Context,
	sockets []RawSocket,
	owners map[uint64]ProcOwner,
	reg *probe.Registry,
	cache map[string]probe.Result,
) []ServiceInfo {
	byID := make(map[string]RawSocket, len(sockets))
	order := make([]string, 0, len(sockets))

	for _, sock := range sockets {
		id := FormatServiceID(sock.Transport, sock.LocalPort)
		if existing, exists := byID[id]; exists {
			// Prefer a specific IP bind over wildcard (0.0.0.0 / ::) for deterministic probing.
			if existing.LocalAddr.IsUnspecified() && !sock.LocalAddr.IsUnspecified() {
				byID[id] = sock
			}
			continue
		}
		byID[id] = sock
		order = append(order, id)
	}

	services := make([]ServiceInfo, len(order))
	var uncached []int
	for i, id := range order {
		sock := byID[id]
		owner := owners[sock.Inode]
		services[i] = ServiceInfo{
			ID:        id,
			BindAddr:  sock.LocalAddr,
			Port:      sock.LocalPort,
			Transport: sock.Transport,
			Protocol:  protocol.ProtocolUnknown,
			PID:       owner.PID,
			Process:   owner.Comm,
		}
		if cache != nil {
			if cached, ok := cache[id]; ok {
				applyCachedProbe(&services[i], cached)
				continue
			}
		}
		if reg != nil {
			uncached = append(uncached, i)
		}
	}

	probeServicesConcurrent(ctx, services, uncached, reg, cache)
	return services
}

func probeServicesConcurrent(
	ctx context.Context,
	services []ServiceInfo,
	indices []int,
	reg *probe.Registry,
	cache map[string]probe.Result,
) {
	if len(indices) == 0 || reg == nil {
		return
	}
	sem := make(chan struct{}, min(len(indices), maxConcurrentProbes))
	var (
		wg      sync.WaitGroup
		cacheMu sync.Mutex
	)
	for _, idx := range indices {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()

			svc := &services[i]
			target := ProbeTargetAddr(svc.BindAddr, svc.Port)
			res, err := reg.ProbeAddr(ctx, target, svc.Transport)
			if err != nil {
				return
			}
			if cache != nil {
				cacheMu.Lock()
				cache[svc.ID] = res
				cacheMu.Unlock()
			}
			applyCachedProbe(svc, res)
		}(idx)
	}
	wg.Wait()
}

func applyCachedProbe(svc *ServiceInfo, res probe.Result) {
	if res.Confirmed {
		svc.Protocol = res.Protocol
		svc.Confirmed = true
		svc.Banner = res.Banner
		svc.Attributes = res.Attributes
	}
}
