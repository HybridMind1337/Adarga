//go:build linux && integration

package integration_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/cli"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

func TestFirewallBackendsLiveNetnsTraffic(t *testing.T) {
	setupNetnsLab(t)

	ctx := t.Context()
	for _, backendName := range []string{"nftables", "iptables+ipset"} {
		t.Run(backendName, func(t *testing.T) {
			runBackendSuite(ctx, t, backendName)
		})
	}
}

func findBackendByName(ctx context.Context, t *testing.T, name string) firewall.Backend {
	t.Helper()
	for _, b := range firewall.NewBackends() {
		if b.Name() == name {
			ok, err := b.Available(ctx)
			if err != nil || !ok {
				t.Fatalf("backend %s unavailable in integration container: ok=%t err=%v", name, ok, err)
			}
			return b
		}
	}
	t.Fatalf("backend %s not registered", name)
	return nil
}

func runBackendSuite(ctx context.Context, t *testing.T, backendName string) {
	t.Helper()

	backend := findBackendByName(ctx, t, backendName)
	t.Cleanup(func() {
		if err := backend.FlushOwned(ctx); err != nil {
			t.Logf("cleanup FlushOwned(%s): %v", backendName, err)
		}
	})

	dbPath := filepath.Join(t.TempDir(), "adarga.db")
	st, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	wl, err := whitelist.New(ctx, st, nil)
	if err != nil {
		t.Fatalf("whitelist.New: %v", err)
	}
	if seedErr := wl.SeedFromInventory(ctx, discovery.Inventory{
		Network: discovery.NetworkInfo{
			HostIPs:      []netip.Addr{netip.MustParseAddr(hostExtIP), netip.MustParseAddr(hostBridgeIP)},
			LocalSubnets: []netip.Prefix{netip.MustParsePrefix("172.30.0.0/24")},
		},
		ActiveAdminIPs: []discovery.AdminSession{
			{IP: netip.MustParseAddr(whitelistedIP), Source: "integration_test"},
		},
	}); seedErr != nil {
		t.Fatalf("SeedFromInventory: %v", seedErr)
	}

	guard := firewall.NewGuard(backend, wl, []uint16{22})
	if baseErr := guard.EnsureBase(ctx); baseErr != nil {
		t.Fatalf("EnsureBase: %v", baseErr)
	}

	hostAddr := fmt.Sprintf("%s:%d", hostExtIP, hostTCPPort)
	dnatAddr := fmt.Sprintf("%s:%d", hostExtIP, dnatHostPort)
	c2Addr := fmt.Sprintf("%s:%d", externalC2IP, externalC2Port)
	wlOutAddr := fmt.Sprintf("%s:%d", whitelistedIP, externalC2Port)
	udpAddr := fmt.Sprintf("%s:%d", hostExtIP, hostUDPPort)

	// Baseline: all paths work before rules.
	mustDialOK(ctx, t, nsClient, attackerIP, hostAddr, "baseline host")
	mustDialOK(ctx, t, nsClient, attackerIP, dnatAddr, "baseline DNAT container")
	mustDialOK(ctx, t, nsContainer, containerIP, c2Addr, "baseline container egress")

	// 1. Ingress ban blocks BOTH host traffic AND DNAT container traffic; whitelist passes.
	eng, err := respond.NewEngine(respond.Options{Guard: guard, Whitelist: wl, Store: st})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if banErr := eng.ManualBan(ctx, netip.MustParsePrefix(attackerIP+"/32"), protocol.DirectionIngress, 30*time.Second, "ingress ban test"); banErr != nil {
		t.Fatalf("ManualBan ingress: %v", banErr)
	}
	mustDialBlocked(ctx, t, nsClient, attackerIP, hostAddr, "banned attacker -> host")
	mustDialBlocked(ctx, t, nsClient, attackerIP, dnatAddr, "banned attacker -> DNAT container")
	mustDialOK(ctx, t, nsClient, whitelistedIP, hostAddr, "whitelisted -> host")
	mustDialOK(ctx, t, nsClient, whitelistedIP, dnatAddr, "whitelisted -> DNAT container")

	// 2. Egress ban blocks container namespace outbound (even though container's bridge subnet is whitelisted),
	//    while whitelisted outbound destination remains reachable.
	if banErr := eng.ManualBan(ctx, netip.MustParsePrefix(externalC2IP+"/32"), protocol.DirectionEgress, 30*time.Second, "container C2 egress ban"); banErr != nil {
		t.Fatalf("ManualBan egress: %v", banErr)
	}
	mustDialBlocked(ctx, t, nsContainer, containerIP, c2Addr, "container -> banned C2")
	mustDialOK(ctx, t, nsContainer, containerIP, wlOutAddr, "container -> whitelisted destination")

	// 3. Kernel-enforced TTL expires WITHOUT agent involvement.
	if ttlErr := guard.Apply(ctx, firewall.Rule{
		ID:        "ttl-kernel-test",
		Action:    firewall.ActionDrop,
		Direction: protocol.DirectionIngress,
		Prefix:    netip.MustParsePrefix(ttlAttackerIP + "/32"),
		TTL:       2 * time.Second,
		Reason:    "kernel TTL expiry verification",
		CreatedAt: time.Now().UTC(),
	}); ttlErr != nil {
		t.Fatalf("Apply 2s TTL rule: %v", ttlErr)
	}
	mustDialBlocked(ctx, t, nsClient, ttlAttackerIP, hostAddr, "2s TTL active")
	time.Sleep(3500 * time.Millisecond)
	mustDialOK(ctx, t, nsClient, ttlAttackerIP, hostAddr, "2s TTL expired in kernel")

	// 4. Port-wide UDP ActionRateLimit is rejected by Guard (protects multiplexed game players);
	//    per-IP UDP ActionRateLimit throttles the target IP, and whitelisted IPs bypass port-wide TCP rate-limits.
	verifyRateLimitAndUDPSafety(ctx, t, guard, hostAddr, udpAddr)

	// 5. FlushOwned NEVER touches foreign tables/chains (simulated Docker rules).
	verifyFlushPreservesForeignRules(ctx, t, guard, backendName, hostAddr)

	// 6. Reconcile after simulated crash + online panic/resume + offline panic.
	verifyCrashReconcileAndPanic(ctx, t, backendName, dbPath, st, wl, hostAddr)
}

func verifyRateLimitAndUDPSafety(ctx context.Context, t *testing.T, guard *firewall.Guard, hostAddr, udpAddr string) {
	t.Helper()

	// Port-wide UDP rate-limit (no Prefix) MUST be rejected to protect multiplexed game players.
	portWideErr := guard.Apply(ctx, firewall.Rule{
		ID:        "udp-port-rl-forbidden",
		Action:    firewall.ActionRateLimit,
		Direction: protocol.DirectionIngress,
		DstPort:   hostUDPPort,
		Transport: protocol.TransportUDP,
		RatePPS:   1,
		Burst:     1,
		TTL:       30 * time.Second,
		Reason:    "port-wide UDP rate-limit must be rejected",
		CreatedAt: time.Now().UTC(),
	})
	if !errors.Is(portWideErr, firewall.ErrBroadRuleForbidden) {
		t.Fatalf("expected ErrBroadRuleForbidden for port-wide UDP rate-limit, got: %v", portWideErr)
	}

	// Per-IP UDP rate-limit IS permitted and throttles only the offending source IP.
	if rlErr := guard.Apply(ctx, firewall.Rule{
		ID:        "udp-ip-rl",
		Action:    firewall.ActionRateLimit,
		Direction: protocol.DirectionIngress,
		Prefix:    netip.MustParsePrefix(rateLimitIP + "/32"),
		DstPort:   hostUDPPort,
		Transport: protocol.TransportUDP,
		RatePPS:   1,
		Burst:     1,
		TTL:       30 * time.Second,
		Reason:    "per-IP UDP rate limit test",
		CreatedAt: time.Now().UTC(),
	}); rlErr != nil {
		t.Fatalf("Apply per-IP UDP rate-limit: %v", rlErr)
	}
	nonWLCount, err := sendUDPBurstFromNS(nsClient, rateLimitIP, udpAddr, 20)
	if err != nil {
		t.Fatalf("UDP burst non-whitelisted: %v", err)
	}
	if nonWLCount >= 10 {
		t.Fatalf("expected non-whitelisted UDP burst to be rate-limited (<10/20), got %d/20", nonWLCount)
	}
	wlCount, err := sendUDPBurstFromNS(nsClient, whitelistedIP, udpAddr, 20)
	if err != nil {
		t.Fatalf("UDP burst whitelisted: %v", err)
	}
	if wlCount != 20 {
		t.Fatalf("whitelisted IP must not be affected by per-IP rate-limit (20/20), got %d/20", wlCount)
	}

	// Whitelisted IP bypasses port-wide TCP ActionRateLimit (adarga_allow_v4 at top of chain).
	if tcpRLErr := guard.Apply(ctx, firewall.Rule{
		ID:        "tcp-port-rl",
		Action:    firewall.ActionRateLimit,
		Direction: protocol.DirectionIngress,
		DstPort:   hostTCPPort,
		Transport: protocol.TransportTCP,
		RatePPS:   1,
		Burst:     1,
		TTL:       30 * time.Second,
		Reason:    "port-wide TCP rate limit whitelist bypass test",
		CreatedAt: time.Now().UTC(),
	}); tcpRLErr != nil {
		t.Fatalf("Apply port-wide TCP rate-limit: %v", tcpRLErr)
	}
	for i := range 3 {
		mustDialOK(ctx, t, nsClient, whitelistedIP, hostAddr, fmt.Sprintf("whitelisted IP bypasses TCP port rate-limit #%d", i+1))
	}
}

func verifyFlushPreservesForeignRules(ctx context.Context, t *testing.T, guard *firewall.Guard, backendName, hostAddr string) {
	t.Helper()

	if backendName == "nftables" {
		mustExec(t, "nft", "add", "table", "inet", "docker_sim")
		mustExec(t, "nft", "add", "chain", "inet", "docker_sim", "foreign_chain")
		t.Cleanup(func() {
			_ = exec.Command("nft", "delete", "table", "inet", "docker_sim").Run() //nolint:errcheck // Test cleanup.
		})
	} else {
		mustExec(t, "iptables", "-N", "DOCKER_SIM")
		t.Cleanup(func() {
			_ = exec.Command("iptables", "-X", "DOCKER_SIM").Run() //nolint:errcheck // Test cleanup.
		})
	}

	if err := guard.FlushOwned(ctx); err != nil {
		t.Fatalf("FlushOwned: %v", err)
	}
	mustDialOK(ctx, t, nsClient, attackerIP, hostAddr, "attacker unblocked after FlushOwned")

	if backendName == "nftables" {
		out := mustExec(t, "nft", "list", "tables")
		if !strings.Contains(out, "docker_sim") {
			t.Fatalf("FlushOwned deleted foreign nftables table docker_sim! tables: %s", out)
		}
		if strings.Contains(out, "adarga") {
			t.Fatalf("FlushOwned left table inet adarga behind: %s", out)
		}
	} else {
		out := mustExec(t, "iptables", "-L", "DOCKER_SIM", "-n")
		if !strings.Contains(out, "DOCKER_SIM") {
			t.Fatalf("FlushOwned damaged foreign chain DOCKER_SIM: %s", out)
		}
		natOut := mustExec(t, "iptables", "-t", "nat", "-L", "PREROUTING", "-n")
		if !strings.Contains(natOut, containerIP) {
			t.Fatalf("FlushOwned damaged nat PREROUTING DNAT rule: %s", natOut)
		}
	}
}

func verifyCrashReconcileAndPanic(
	ctx context.Context,
	t *testing.T,
	backendName string,
	dbPath string,
	st *store.Store,
	wl *whitelist.List,
	hostAddr string,
) {
	t.Helper()

	// Fresh backend + engine simulating process restart after crash: ReconcileStartup restores persisted bans!
	backend2 := findBackendByName(ctx, t, backendName)
	guard2 := firewall.NewGuard(backend2, wl, []uint16{22})
	eng2, err := respond.NewEngine(respond.Options{Guard: guard2, Whitelist: wl, Store: st})
	if err != nil {
		t.Fatalf("crash-recovery NewEngine: %v", err)
	}
	if recErr := eng2.ReconcileStartup(ctx); recErr != nil {
		t.Fatalf("ReconcileStartup after crash: %v", recErr)
	}
	mustDialBlocked(ctx, t, nsClient, attackerIP, hostAddr, "attacker re-blocked after crash ReconcileStartup")

	// Online panic via real Unix socket + CLI -> flushes rules & persists disabled=true across restart.
	sockPath := filepath.Join(t.TempDir(), "adarga.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/panic", func(w http.ResponseWriter, _ *http.Request) {
		if pErr := eng2.Panic(ctx); pErr != nil {
			http.Error(w, pErr.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/v1/resume", func(w http.ResponseWriter, _ *http.Request) {
		if rErr := eng2.Resume(ctx); rErr != nil {
			http.Error(w, rErr.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(ln) //nolint:errcheck // Returns http.ErrServerClosed on shutdown.
	}()
	defer func() { _ = srv.Close() }()

	runCLI(ctx, t, "--socket", sockPath, "panic")
	mustDialOK(ctx, t, nsClient, attackerIP, hostAddr, "attacker unblocked after online panic")

	// Restart while panicked -> MUST stay disabled until `adarga resume`.
	if recErr := eng2.ReconcileStartup(ctx); recErr != nil {
		t.Fatalf("ReconcileStartup while panicked: %v", recErr)
	}
	if !eng2.IsDisabled() {
		t.Fatal("engine must stay disabled across restart until explicit resume")
	}

	// Resume via CLI -> re-enables protection.
	runCLI(ctx, t, "--socket", sockPath, "resume")
	if eng2.IsDisabled() {
		t.Fatal("engine must not be disabled after resume")
	}

	// Offline panic: install a fresh ban, close bbolt (simulating dead daemon), run CLI against dead socket!
	if banErr := eng2.ManualBan(ctx, netip.MustParsePrefix(attackerIP+"/32"), protocol.DirectionIngress, 30*time.Second, "pre-offline-panic"); banErr != nil {
		t.Fatalf("ManualBan before offline panic: %v", banErr)
	}
	mustDialBlocked(ctx, t, nsClient, attackerIP, hostAddr, "attacker blocked before offline panic")

	if closeErr := st.Close(); closeErr != nil {
		t.Fatalf("close store simulating dead daemon: %v", closeErr)
	}

	runCLI(ctx, t, "--socket", filepath.Join(t.TempDir(), "missing.sock"), "panic", "--db", dbPath)
	mustDialOK(ctx, t, nsClient, attackerIP, hostAddr, "attacker unblocked after offline panic")

	// Re-open bbolt as restarted daemon: offline panic MUST have persisted disabled=true!
	st2, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("reopen store after offline panic: %v", err)
	}
	defer func() { _ = st2.Close() }()
	state, err := respond.LoadProtectionState(ctx, st2)
	if err != nil || !state.Disabled {
		t.Fatalf("offline panic did not persist disabled=true: state=%+v err=%v", state, err)
	}
}

func runCLI(ctx context.Context, t *testing.T, args ...string) {
	t.Helper()
	var out bytes.Buffer
	cmd := cli.NewRootCmd(cli.RootOptions{Out: &out, ErrOut: &out}) //nolint:contextcheck // Cobra injects ctx via ExecuteContext.
	cmd.SetArgs(args)
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("adarga %v failed: %v (out=%s)", args, err, out.String())
	}
}

func mustDialOK(ctx context.Context, t *testing.T, nsName, srcIP, dstAddr, label string) {
	t.Helper()
	if err := dialTCPFromNS(ctx, nsName, srcIP, dstAddr, 1500*time.Millisecond); err != nil {
		t.Fatalf("%s: expected TCP %s -> %s to succeed, got: %v", label, srcIP, dstAddr, err)
	}
}

func mustDialBlocked(ctx context.Context, t *testing.T, nsName, srcIP, dstAddr, label string) {
	t.Helper()
	if err := dialTCPFromNS(ctx, nsName, srcIP, dstAddr, 450*time.Millisecond); err == nil {
		t.Fatalf("%s: expected TCP %s -> %s to be BLOCKED, but connection succeeded", label, srcIP, dstAddr)
	}
}
