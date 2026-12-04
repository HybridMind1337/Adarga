//go:build linux && integration

package integration_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	nsClient    = "adarga_it_cli"
	nsContainer = "adarga_it_ctr"

	hostExtIP      = "10.200.1.1"
	attackerIP     = "10.200.1.10"
	ttlAttackerIP  = "10.200.1.11"
	rateLimitIP    = "10.200.1.12"
	whitelistedIP  = "10.200.1.20"
	externalC2IP   = "10.200.1.30"
	hostBridgeIP   = "172.30.0.1"
	containerIP    = "172.30.0.2"
	hostTCPPort    = 18001
	hostUDPPort    = 18002
	dnatHostPort   = 18080
	ctrTCPPort     = 8080
	externalC2Port = 19090
)

type netnsLab struct {
	t      *testing.T
	stopCh chan struct{}
}

func setupNetnsLab(t *testing.T) {
	t.Helper()
	lab := &netnsLab{t: t, stopCh: make(chan struct{})}

	cleanupNetnsLab()

	cmds := [][]string{
		{"ip", "netns", "add", nsClient},
		{"ip", "netns", "add", nsContainer},

		// Client <-> Host veth pair.
		{"ip", "link", "add", "veth_ext", "type", "veth", "peer", "name", "veth_cli"},
		{"ip", "link", "set", "veth_cli", "netns", nsClient},
		{"ip", "addr", "add", hostExtIP + "/24", "dev", "veth_ext"},
		{"ip", "link", "set", "veth_ext", "up"},
		{"ip", "netns", "exec", nsClient, "ip", "link", "set", "lo", "up"},
		{"ip", "netns", "exec", nsClient, "ip", "addr", "add", attackerIP + "/24", "dev", "veth_cli"},
		{"ip", "netns", "exec", nsClient, "ip", "addr", "add", ttlAttackerIP + "/24", "dev", "veth_cli"},
		{"ip", "netns", "exec", nsClient, "ip", "addr", "add", rateLimitIP + "/24", "dev", "veth_cli"},
		{"ip", "netns", "exec", nsClient, "ip", "addr", "add", whitelistedIP + "/24", "dev", "veth_cli"},
		{"ip", "netns", "exec", nsClient, "ip", "addr", "add", externalC2IP + "/24", "dev", "veth_cli"},
		{"ip", "netns", "exec", nsClient, "ip", "link", "set", "veth_cli", "up"},
		{"ip", "netns", "exec", nsClient, "ip", "route", "add", "default", "via", hostExtIP},

		// Host <-> Container veth pair (simulating Docker bridge + container).
		{"ip", "link", "add", "veth_br", "type", "veth", "peer", "name", "veth_ctr"},
		{"ip", "link", "set", "veth_ctr", "netns", nsContainer},
		{"ip", "addr", "add", hostBridgeIP + "/24", "dev", "veth_br"},
		{"ip", "link", "set", "veth_br", "up"},
		{"ip", "netns", "exec", nsContainer, "ip", "link", "set", "lo", "up"},
		{"ip", "netns", "exec", nsContainer, "ip", "addr", "add", containerIP + "/24", "dev", "veth_ctr"},
		{"ip", "netns", "exec", nsContainer, "ip", "link", "set", "veth_ctr", "up"},
		{"ip", "netns", "exec", nsContainer, "ip", "route", "add", "default", "via", hostBridgeIP},

		// Simulated Docker DNAT (10.200.1.1:18080 -> 172.30.0.2:8080), MASQUERADE,
		// and FORWARD accept rules (required on Docker hosts where FORWARD policy is DROP).
		{"iptables", "-t", "nat", "-A", "PREROUTING", "-d", hostExtIP, "-p", "tcp", "--dport", fmt.Sprintf("%d", dnatHostPort), "-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", containerIP, ctrTCPPort)},
		{"iptables", "-t", "nat", "-A", "POSTROUTING", "-s", "172.30.0.0/24", "-o", "veth_ext", "-j", "MASQUERADE"},
		{"iptables", "-I", "FORWARD", "1", "-i", "veth_ext", "-o", "veth_br", "-j", "ACCEPT"},
		{"iptables", "-I", "FORWARD", "1", "-i", "veth_br", "-o", "veth_ext", "-j", "ACCEPT"},
	}

	for _, args := range cmds {
		mustExec(t, args...)
	}

	lab.startTCPListener("", fmt.Sprintf("%s:%d", hostExtIP, hostTCPPort))
	lab.startTCPListener(nsContainer, fmt.Sprintf("%s:%d", containerIP, ctrTCPPort))
	lab.startTCPListener(nsClient, fmt.Sprintf("%s:%d", externalC2IP, externalC2Port))
	lab.startTCPListener(nsClient, fmt.Sprintf("%s:%d", whitelistedIP, externalC2Port))

	t.Cleanup(func() {
		close(lab.stopCh)
		cleanupNetnsLab()
	})
}

func cleanupNetnsLab() {
	for _, args := range [][]string{
		{"iptables", "-D", "FORWARD", "-i", "veth_ext", "-o", "veth_br", "-j", "ACCEPT"},
		{"iptables", "-D", "FORWARD", "-i", "veth_br", "-o", "veth_ext", "-j", "ACCEPT"},
		{"iptables", "-t", "nat", "-D", "PREROUTING", "-d", hostExtIP, "-p", "tcp", "--dport", fmt.Sprintf("%d", dnatHostPort), "-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", containerIP, ctrTCPPort)},
		{"iptables", "-t", "nat", "-D", "POSTROUTING", "-s", "172.30.0.0/24", "-o", "veth_ext", "-j", "MASQUERADE"},
		{"ip", "link", "del", "veth_ext"},
		{"ip", "link", "del", "veth_br"},
		{"ip", "netns", "del", nsClient},
		{"ip", "netns", "del", nsContainer},
	} {
		_ = exec.Command(args[0], args[1:]...).Run() //nolint:errcheck // Best-effort netns teardown.
	}
}

func mustExec(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("command %q failed: %v\noutput: %s", strings.Join(args, " "), err, string(out))
	}
	return string(out)
}

func runInNetns(nsName string, fn func() error) error {
	if nsName == "" {
		return fn()
	}

	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		origFD, err := os.Open("/proc/self/ns/net")
		if err != nil {
			errCh <- fmt.Errorf("open original netns: %w", err)
			return
		}
		defer func() { _ = origFD.Close() }()

		targetFD, err := os.Open("/var/run/netns/" + nsName)
		if err != nil {
			errCh <- fmt.Errorf("open netns %s: %w", nsName, err)
			return
		}
		defer func() { _ = targetFD.Close() }()

		if err := unix.Setns(int(targetFD.Fd()), unix.CLONE_NEWNET); err != nil {
			errCh <- fmt.Errorf("setns %s: %w", nsName, err)
			return
		}
		defer func() { _ = unix.Setns(int(origFD.Fd()), unix.CLONE_NEWNET) }() //nolint:errcheck // Restore thread netns on exit.

		errCh <- fn()
	}()
	return <-errCh
}

func (l *netnsLab) startTCPListener(nsName, addr string) {
	l.t.Helper()
	var ln net.Listener
	if err := runInNetns(nsName, func() error {
		var err error
		ln, err = net.Listen("tcp4", addr)
		return err
	}); err != nil {
		l.t.Fatalf("listen tcp %s in %q: %v", addr, nsName, err)
	}

	go func() {
		<-l.stopCh
		_ = ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("OK")) //nolint:errcheck // Best-effort echo reply in test listener.
			_ = conn.Close()
		}
	}()
}

func dialTCPFromNS(ctx context.Context, nsName, srcIP, dstAddr string, timeout time.Duration) error {
	return runInNetns(nsName, func() error {
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		d := net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcIP)},
			Timeout:   timeout,
		}
		conn, err := d.DialContext(dialCtx, "tcp4", dstAddr)
		if err != nil {
			return err
		}
		_ = conn.Close()
		return nil
	})
}

func sendUDPBurstFromNS(nsName, srcIP, dstAddr string, count int) (int, error) {
	pc, err := net.ListenPacket("udp4", dstAddr)
	if err != nil {
		return 0, fmt.Errorf("listen udp %s: %w", dstAddr, err)
	}
	defer func() { _ = pc.Close() }()

	received := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		for {
			if setErr := pc.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); setErr != nil {
				return
			}
			if _, _, rErr := pc.ReadFrom(buf); rErr != nil {
				return
			}
			received++
		}
	}()

	sendErr := runInNetns(nsName, func() error {
		conn, dErr := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(srcIP)}, mustResolveUDP(dstAddr))
		if dErr != nil {
			return dErr
		}
		defer func() { _ = conn.Close() }()
		for range count {
			if _, wErr := conn.Write([]byte("ping")); wErr != nil {
				return wErr
			}
		}
		return nil
	})
	<-done
	return received, sendErr
}

func mustResolveUDP(addr string) *net.UDPAddr {
	u, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		panic(err)
	}
	return u
}
