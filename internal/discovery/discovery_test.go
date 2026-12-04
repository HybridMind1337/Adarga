package discovery_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestSystemParsersAndCapabilities(t *testing.T) {
	t.Parallel()

	distro, ver := discovery.ParseOSRelease("NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n")
	if distro != "debian" || ver != "12" {
		t.Fatalf("ParseOSRelease = (%q, %q), want (debian, 12)", distro, ver)
	}

	maj, minVer, ok := discovery.ParseKernelVersion("6.8.0-45-generic")
	if !ok || maj != 6 || minVer != 8 {
		t.Fatalf("ParseKernelVersion = (%d, %d, %v), want (6, 8, true)", maj, minVer, ok)
	}

	if got := discovery.DetectVirtualizationFromSignals(discovery.VirtSignals{HasProcVZ: true}); got != discovery.VirtOpenVZ {
		t.Fatalf("OpenVZ detection got %v", got)
	}
	if got := discovery.DetectVirtualizationFromSignals(discovery.VirtSignals{DMIProduct: "Standard PC (Q35 + ICH9, 2009)", DMIVendor: "QEMU"}); got != discovery.VirtKVM {
		t.Fatalf("KVM detection got %v", got)
	}
	if got := discovery.DetectVirtualizationFromSignals(discovery.VirtSignals{InitEnviron: "container=lxc"}); got != discovery.VirtLXC {
		t.Fatalf("LXC detection got %v", got)
	}

	// TC egress: TCX on >= 6.6, clsact on 5.15, none when BPF unavailable.
	if got := discovery.SelectEgressHook(6, 6, true); got != discovery.EgressTCX {
		t.Fatalf("6.6 egress hook = %v, want TCX", got)
	}
	if got := discovery.SelectEgressHook(6, 1, true); got != discovery.EgressTCClsact {
		t.Fatalf("6.1 egress hook = %v, want clsact", got)
	}
	if got := discovery.SelectEgressHook(6, 8, false); got != discovery.EgressNone {
		t.Fatalf("no-bpf egress hook = %v, want none", got)
	}

	// XDP candidacy only (never guessing native vs generic by NIC driver name).
	if got := discovery.EvaluateXDPCandidate(6, 8, discovery.VirtKVM, true); got != discovery.XDPCandidate {
		t.Fatalf("KVM 6.8 XDP = %v, want candidate", got)
	}
	if got := discovery.EvaluateXDPCandidate(6, 8, discovery.VirtOpenVZ, true); got != discovery.XDPNone {
		t.Fatalf("OpenVZ XDP = %v, want none", got)
	}
	if got := discovery.EvaluateXDPCandidate(5, 4, discovery.VirtKVM, true); got != discovery.XDPNone {
		t.Fatalf("5.4 XDP = %v, want none", got)
	}
}

func TestFirewallEvaluationObserveOnlyAndModulesDep(t *testing.T) {
	t.Parallel()

	dep := "kernel/net/netfilter/ipset/ip_set.ko.zst: kernel/net/netfilter/nfnetlink.ko.zst\nkernel/net/netfilter/nf_tables.ko.xz:\n"
	if !discovery.HasModuleInDep(dep, "ip_set") {
		t.Fatalf("expected ip_set match in modules.dep")
	}
	if !discovery.HasModuleInDep(dep, "nf_tables") {
		t.Fatalf("expected nf_tables match in modules.dep")
	}
	if discovery.HasModuleInDep(dep, "nonexistent_mod") {
		t.Fatalf("unexpected match for nonexistent_mod")
	}

	// No nftables + iptables present + ip_set missing => ObserveOnly=true + explicit warning.
	fw := discovery.EvaluateFirewallCapabilities(false, true, false, true)
	if fw.Recommended != discovery.FirewallNone || !fw.ObserveOnly || len(fw.Warnings) == 0 || !strings.Contains(fw.Warnings[0], "ip_set") {
		t.Fatalf("expected FirewallNone + ObserveOnly with ip_set warning, got %+v", fw)
	}
	if !fw.DockerChainsFound {
		t.Fatalf("expected DockerChainsFound=true")
	}

	fwOK := discovery.EvaluateFirewallCapabilities(false, true, true, false)
	if fwOK.Recommended != discovery.FirewallIPTablesIPSet || fwOK.ObserveOnly || len(fwOK.Warnings) != 0 {
		t.Fatalf("expected iptables+ipset without warnings, got %+v", fwOK)
	}
}

func TestResolvConfLogsAndActiveVsSuggestedAdmins(t *testing.T) {
	t.Parallel()

	dns := discovery.ParseResolvConf("# resolv\nnameserver 1.1.1.1\nnameserver 1.1.1.1\nnameserver 2606:4700:4700::1111\n")
	if len(dns) != 2 || dns[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("unexpected DNS list: %v", dns)
	}

	// Parse who -u and loginctl output (survives sudo env_reset).
	whoIPs := discovery.ParseWhoOutput("root     pts/0        2026-12-03 10:00   .          1234 (203.0.113.5)\nuser pts/1 2026-12-03 10:01 . 1235 (127.0.0.1)\n")
	if len(whoIPs) != 1 || whoIPs[0] != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("ParseWhoOutput = %v, want [203.0.113.5]", whoIPs)
	}

	logindIPs := discovery.ParseLoginctlSessions("RemoteHost=198.51.100.88\n42 0 root seat0 pts/0 198.51.100.89\n")
	if len(logindIPs) != 2 || logindIPs[0] != netip.MustParseAddr("198.51.100.88") {
		t.Fatalf("ParseLoginctlSessions = %v", logindIPs)
	}

	// Historical auth logs must ONLY appear in SuggestedAdminIPs, NEVER ActiveAdminIPs.
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "etc", "nginx", "nginx.conf"), "http {\n  access_log /var/log/nginx/access.log;\n  include sites-enabled/*.conf;\n}\n")
	mustWriteFile(t, filepath.Join(root, "etc", "nginx", "sites-enabled", "panel.conf"), "server {\n  error_log /var/log/nginx/panel.err warn;\n}\n")
	mustWriteFile(t, filepath.Join(root, "etc", "apache2", "apache2.conf"), "ErrorLog /var/log/apache2/error.log\nCustomLog /var/log/apache2/access.log combined\n")
	authLog := filepath.Join(root, "var", "log", "auth.log")
	mustWriteFile(t, authLog, "Jul 1 10:00:01 vps sshd[12]: Accepted publickey for root from 198.51.100.77 port 51234 ssh2\n")

	logs := discovery.DiscoverLogs(root)
	if len(logs) < 5 {
		t.Fatalf("expected >=5 discovered log sources, got %+v", logs)
	}

	active, suggested := discovery.DetectAdminSessions(context.Background(), []string{authLog})
	for _, a := range active {
		if a.IP == netip.MustParseAddr("198.51.100.77") {
			t.Fatalf("historical auth_log IP must NOT be placed in ActiveAdminIPs")
		}
	}
	foundSuggested := false
	for _, s := range suggested {
		if s.IP == netip.MustParseAddr("198.51.100.77") && s.Source == "auth_log" {
			foundSuggested = true
		}
	}
	if !foundSuggested {
		t.Fatalf("expected 198.51.100.77 in SuggestedAdminIPs, got %+v", suggested)
	}
}

func TestAgentSnapshotSaveStateAndDiff(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), "state.json")
	agent := discovery.NewAgent(discovery.Options{
		RootFS:    t.TempDir(),
		StatePath: statePath,
	})

	inv, err := agent.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}
	if inv.System.Hostname == "" {
		t.Fatalf("expected non-empty hostname")
	}

	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("expected state.json written: %v", err)
	}
	var parsed discovery.Inventory
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("state.json invalid JSON: %v", err)
	}

	prev := discovery.Inventory{
		Services: []discovery.ServiceInfo{{ID: "tcp:22", Port: 22, Transport: protocol.TransportTCP}},
	}
	cur := discovery.Inventory{
		Services: []discovery.ServiceInfo{
			{ID: "tcp:22", Port: 22, Transport: protocol.TransportTCP},
			{ID: "udp:27015", Port: 27015, Transport: protocol.TransportUDP, Protocol: protocol.ProtocolSource},
		},
	}

	delta, changed := discovery.DiffInventory(prev, cur, "docker:start:cs2")
	if !changed || len(delta.AddedServices) != 1 || delta.AddedServices[0].ID != "udp:27015" {
		t.Fatalf("unexpected delta: changed=%v delta=%+v", changed, delta)
	}
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
