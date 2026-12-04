package discovery_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/discovery/probe"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

// Realistic Linux /proc/net/{tcp,tcp6,udp} fixtures covering:
// - wildcard (0.0.0.0) vs specific IP (192.0.2.10) binds on the same port
// - IPv4-mapped IPv6 (::ffff:192.0.2.1) normalized to IPv4
// - non-LISTEN TCP states skipped (01 = ESTABLISHED)
// - UDP sockets and sockets with no matching process owner (inode absent)
const (
	fixtureProcNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10001 1 0 100 0 0 10 0
   1: 0A0200C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10002 1 0 100 0 0 10 0
   2: 0A0200C0:0050 057100CB:C350 01 00000000:00000000 00:00000000 00000000    33        0 10003 1 0 100 0 0 10 0
   3: 00000000:63DD 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99999 1 0 100 0 0 10 0
`
	fixtureProcNetTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF0000010200C0:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20001 1 0 100 0 0 10 0
   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 20002 1 0 100 0 0 10 0
`
	fixtureProcNetUDP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:6987 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 30001 2 0 0
`
)

func TestParseProcNetFixturesAndCollectServices(t *testing.T) {
	t.Parallel()

	tcpSockets := discovery.ParseProcNetSockets(fixtureProcNetTCP, protocol.TransportTCP, true)
	if len(tcpSockets) != 3 {
		t.Fatalf("expected 3 LISTEN TCP sockets (skipping ESTABLISHED), got %d: %+v", len(tcpSockets), tcpSockets)
	}

	tcp6Sockets := discovery.ParseProcNetSockets(fixtureProcNetTCP6, protocol.TransportTCP, true)
	if len(tcp6Sockets) != 2 {
		t.Fatalf("expected 2 LISTEN TCP6 sockets, got %d", len(tcp6Sockets))
	}
	// First row is ::ffff:192.0.2.1:443 -> must be normalized to pure IPv4 192.0.2.1.
	if !tcp6Sockets[0].LocalAddr.Is4() || tcp6Sockets[0].LocalAddr != netip.MustParseAddr("192.0.2.1") || tcp6Sockets[0].LocalPort != 443 {
		t.Fatalf("IPv4-mapped socket = (%s, %d), want (192.0.2.1, 443)", tcp6Sockets[0].LocalAddr, tcp6Sockets[0].LocalPort)
	}

	udpSockets := discovery.ParseProcNetSockets(fixtureProcNetUDP, protocol.TransportUDP, false)
	if len(udpSockets) != 1 || udpSockets[0].LocalPort != 27015 {
		t.Fatalf("UDP socket = %+v, want port 27015", udpSockets)
	}

	all := append(append(tcpSockets, tcp6Sockets...), udpSockets...)
	owners := map[uint64]discovery.ProcOwner{
		10002: {PID: 412, Comm: "sshd"},
		20001: {PID: 810, Comm: "nginx"},
		30001: {PID: 990, Comm: "srcds_linux"},
		// Inode 99999 (port 25565) intentionally omitted -> socket without process owner.
	}

	cache := map[string]probe.Result{
		"tcp:22": {Protocol: protocol.ProtocolSSH, Confirmed: true, Banner: "SSH-2.0-OpenSSH_9.6"},
	}

	services := discovery.CollectServices(context.Background(), all, owners, nil, cache)
	byID := make(map[string]discovery.ServiceInfo, len(services))
	for _, s := range services {
		byID[s.ID] = s
	}

	// Port 22 had both wildcard 0.0.0.0 and specific 192.0.2.10 -> specific IP must win.
	sshSvc, ok := byID["tcp:22"]
	if !ok || sshSvc.BindAddr != netip.MustParseAddr("192.0.2.10") || sshSvc.Process != "sshd" || !sshSvc.Confirmed {
		t.Fatalf("unexpected tcp:22 service: %+v", sshSvc)
	}

	// Port 25565 had no owning process -> PID=0, Process="".
	mcSvc, ok := byID["tcp:25565"]
	if !ok || mcSvc.PID != 0 || mcSvc.Process != "" {
		t.Fatalf("unexpected orphan tcp:25565 service: %+v", mcSvc)
	}

	// Port 443 normalized from ::ffff:192.0.2.1.
	httpsSvc, ok := byID["tcp:443"]
	if !ok || httpsSvc.BindAddr != netip.MustParseAddr("192.0.2.1") || httpsSvc.Process != "nginx" {
		t.Fatalf("unexpected tcp:443 service: %+v", httpsSvc)
	}

	// UDP 27015 discovered.
	if udpSvc, exists := byID["udp:27015"]; !exists || udpSvc.Process != "srcds_linux" {
		t.Fatalf("unexpected udp:27015 service: %+v", udpSvc)
	}
}

func TestLinuxDetectServicesWithFixtureProcRootAndLiveSocket(t *testing.T) {
	t.Parallel()

	if runtime.GOOS != "linux" {
		t.Skip("linux-only /proc fixture test")
	}

	// 1. Test real /proc discovery against an ephemeral loopback SSH banner listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			if _, wErr := c.Write([]byte("SSH-2.0-AdargaTest\r\n")); wErr != nil {
				_ = c.Close()
				continue
			}
			_ = c.Close()
		}
	}()

	addrPort := netip.MustParseAddrPort(ln.Addr().String())
	reg := probe.NewRegistry(probe.Deps{Timeout: 400 * time.Millisecond, RatePerSec: 100, Burst: 100})
	agent := discovery.NewAgent(discovery.Options{
		RootFS: t.TempDir(),
		Probes: reg,
	})

	inv, err := agent.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}

	wantID := discovery.FormatServiceID(protocol.TransportTCP, addrPort.Port())
	foundLive := false
	for _, s := range inv.Services {
		if s.ID == wantID && s.Confirmed && s.Protocol == protocol.ProtocolSSH {
			foundLive = true
			break
		}
	}
	if !foundLive {
		t.Fatalf("expected live loopback listener %s confirmed as SSH in %+v", wantID, inv.Services)
	}

	// 2. Test custom ProcRoot containing synthetic /proc/net/{tcp,tcp6,udp} files and PID symlink.
	fakeProc := t.TempDir()
	mustWriteFile(t, filepath.Join(fakeProc, "net", "tcp"), fixtureProcNetTCP)
	mustWriteFile(t, filepath.Join(fakeProc, "net", "tcp6"), fixtureProcNetTCP6)
	mustWriteFile(t, filepath.Join(fakeProc, "net", "udp"), fixtureProcNetUDP)
	mustWriteFile(t, filepath.Join(fakeProc, "412", "comm"), "sshd\n")
	if mkErr := os.MkdirAll(filepath.Join(fakeProc, "412", "fd"), 0o700); mkErr != nil {
		t.Fatalf("mkdir fd: %v", mkErr)
	}
	if symErr := os.Symlink("socket:[10002]", filepath.Join(fakeProc, "412", "fd", "3")); symErr != nil {
		t.Fatalf("symlink socket inode: %v", symErr)
	}

	fakeAgent := discovery.NewAgent(discovery.Options{
		RootFS:   t.TempDir(),
		ProcRoot: fakeProc,
		Probes:   probe.NewRegistry(probe.Deps{Timeout: 50 * time.Millisecond, RatePerSec: 100, Burst: 100}),
	})
	fakeInv, err := fakeAgent.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("fakeProc Snapshot failed: %v", err)
	}
	if len(fakeInv.Services) < 4 {
		t.Fatalf("expected >=4 services from fixture procfs, got %+v", fakeInv.Services)
	}
}
