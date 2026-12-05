package respond_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

type memBackend struct {
	mu      sync.Mutex
	rules   map[string]firewall.Rule
	allowed []netip.Prefix
	flushed int
}

func newMemBackend() *memBackend { return &memBackend{rules: make(map[string]firewall.Rule)} }

func (m *memBackend) Name() string                              { return "mem" }
func (m *memBackend) Available(_ context.Context) (bool, error) { return true, nil }
func (m *memBackend) EnsureBase(_ context.Context) error        { return nil }
func (m *memBackend) Close() error                              { return nil }

func (m *memBackend) SyncWhitelist(_ context.Context, prefixes []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowed = append(m.allowed[:0], prefixes...)
	return nil
}

func (m *memBackend) Apply(_ context.Context, r firewall.Rule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rules[r.ID] = r
	return nil
}

func (m *memBackend) Remove(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rules, id)
	return nil
}

func (m *memBackend) List(_ context.Context) ([]firewall.Rule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]firewall.Rule, 0, len(m.rules))
	for _, r := range m.rules {
		out = append(out, r)
	}
	return out, nil
}

func (m *memBackend) Reconcile(_ context.Context, desired []firewall.Rule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.rules)
	for _, r := range desired {
		m.rules[r.ID] = r
	}
	return nil
}

func (m *memBackend) FlushOwned(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.rules)
	m.flushed++
	return nil
}

type alertRecorder struct {
	mu     sync.Mutex
	alerts []respond.Alert
}

func (a *alertRecorder) Notify(_ context.Context, alert respond.Alert) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.alerts = append(a.alerts, alert)
}

func (a *alertRecorder) hasKind(k respond.AlertKind) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, al := range a.alerts {
		if al.Kind == k {
			return true
		}
	}
	return false
}

func TestEscalationLadderCircuitBreakerAndPanicResume(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clk := clock.NewManual(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), 1000)
	dbPath := filepath.Join(t.TempDir(), "adarga.db")
	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	wl, err := whitelist.New(ctx, st, clk)
	if err != nil {
		t.Fatalf("whitelist.New: %v", err)
	}
	if seedErr := wl.SeedFromInventory(ctx, discovery.Inventory{
		ActiveAdminIPs: []discovery.AdminSession{{IP: netip.MustParseAddr("203.0.113.5"), Source: "sshd_ancestor_socket"}},
	}); seedErr != nil {
		t.Fatalf("SeedFromInventory: %v", seedErr)
	}

	mem := newMemBackend()
	alerts := &alertRecorder{}
	guard := firewall.NewGuard(mem, wl, []uint16{22})
	eng, err := respond.NewEngine(respond.Options{
		Guard:     guard,
		Whitelist: wl,
		Store:     st,
		Clock:     clk,
		Alerts:    alerts,
		BanPerMin: 2,
		BanBurst:  2,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Level 0: low confidence observes without banning.
	decs0, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "udp_flood",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources:   []netip.Addr{netip.MustParseAddr("198.51.100.10")},
		Evidence:  detect.Evidence{Metric: metrics.MetricUDPPPS, Observed: 5000, Confidence: 0.2, Summary: "warming up"},
	}})
	if err != nil || len(decs0) != 1 || decs0[0].Level != respond.LevelObserve {
		t.Fatalf("low confidence got (%+v, %v), want LevelObserve", decs0, err)
	}

	// Level 2 -> Level 3 repeat offender escalation; whitelisted admin IP skipped.
	attacker := netip.MustParseAddr("198.51.100.20")
	finding := detect.Finding{
		Detector:  "ssh_brute",
		Category:  detect.CategorySSHBrute,
		Severity:  detect.SeverityCritical,
		ServiceID: "tcp:22",
		DstPort:   22,
		Transport: protocol.TransportTCP,
		Direction: protocol.DirectionIngress,
		Sources:   []netip.Addr{netip.MustParseAddr("203.0.113.5"), attacker},
		Evidence:  detect.Evidence{Metric: metrics.MetricAuthFailRate, Observed: 50, Baseline: 1, Confidence: 0.95, Summary: "ssh brute"},
	}

	decs2, err := eng.Handle(ctx, []detect.Finding{finding})
	if err != nil || len(decs2) != 1 || decs2[0].Level != respond.LevelTempBan {
		t.Fatalf("first critical offense got (%+v, %v), want LevelTempBan", decs2, err)
	}
	decs3, err := eng.Handle(ctx, []detect.Finding{finding})
	if err != nil || len(decs3) != 1 || decs3[0].Level != respond.LevelLongBan {
		t.Fatalf("repeat offense got (%+v, %v), want LevelLongBan", decs3, err)
	}

	// Third ban trips circuit breaker (BanBurst=2) -> LevelShield.
	decs4, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "udp_flood",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources:   []netip.Addr{netip.MustParseAddr("198.51.100.21")},
		Evidence:  detect.Evidence{Metric: metrics.MetricUDPPPS, Observed: 50000, Confidence: 0.99, Summary: "flood"},
	}})
	if err != nil || len(decs4) != 1 || decs4[0].Level != respond.LevelShield {
		t.Fatalf("circuit breaker got (%+v, %v), want LevelShield", decs4, err)
	}

	// Panic persists disabled=true across restarts and notifies Discord.
	if panicErr := eng.Panic(ctx); panicErr != nil {
		t.Fatalf("Panic failed: %v", panicErr)
	}
	if !eng.IsDisabled() || !alerts.hasKind(respond.AlertPanicDisabled) {
		t.Fatalf("expected disabled=true and AlertPanicDisabled emitted")
	}
	if banErr := eng.ManualBan(ctx, netip.MustParsePrefix("198.51.100.88/32"), protocol.DirectionIngress, defaults.TempBanTTL, "blocked"); !errors.Is(banErr, respond.ErrProtectionDisabled) {
		t.Fatalf("ManualBan while disabled = %v, want ErrProtectionDisabled", banErr)
	}

	// Simulate full daemon restart: fresh Engine reading same bbolt MUST stay disabled!
	eng2, err := respond.NewEngine(respond.Options{
		Guard:     guard,
		Whitelist: wl,
		Store:     st,
		Clock:     clk,
		Alerts:    alerts,
	})
	if err != nil {
		t.Fatalf("restart NewEngine: %v", err)
	}
	if recErr := eng2.ReconcileStartup(ctx); recErr != nil {
		t.Fatalf("restart ReconcileStartup: %v", recErr)
	}
	if !eng2.IsDisabled() {
		t.Fatal("disabled panic flag did not survive daemon restart")
	}

	// Explicit Resume clears flag, re-initializes base/allow sets, and notifies Discord.
	if resErr := eng2.Resume(ctx); resErr != nil {
		t.Fatalf("Resume failed: %v", resErr)
	}
	if eng2.IsDisabled() || !alerts.hasKind(respond.AlertProtectionResumed) {
		t.Fatal("Resume did not re-enable protection or emit AlertProtectionResumed")
	}
}

func TestIPv6Minimum64AndSubnetExpansionGuards(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clk := clock.NewManual(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), 1000)
	wl, err := whitelist.New(ctx, nil, clk)
	if err != nil {
		t.Fatalf("whitelist.New: %v", err)
	}
	if seedErr := wl.SeedFromInventory(ctx, discovery.Inventory{
		ActiveAdminIPs: []discovery.AdminSession{{IP: netip.MustParseAddr("203.0.113.5"), Source: "who"}},
	}); seedErr != nil {
		t.Fatalf("SeedFromInventory: %v", seedErr)
	}

	mem := newMemBackend()
	guard := firewall.NewGuard(mem, wl, []uint16{22})
	if baseErr := guard.EnsureBase(ctx); baseErr != nil {
		t.Fatalf("EnsureBase: %v", baseErr)
	}

	eng, err := respond.NewEngine(respond.Options{
		Guard:     guard,
		Whitelist: wl,
		Clock:     clk,
		BanPerMin: 100,
		BanBurst:  100,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. IPv6 attacker /128 MUST be normalized to /64.
	v6Decs, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "l7_flood",
		Category:  detect.CategoryL7Flood,
		Severity:  detect.SeverityCritical,
		ServiceID: "tcp:443",
		DstPort:   443,
		Transport: protocol.TransportTCP,
		Direction: protocol.DirectionIngress,
		Sources:   []netip.Addr{netip.MustParseAddr("2001:db8:dead:beef::1234")},
		Evidence:  detect.Evidence{Confidence: 0.99, Summary: "ipv6 flood"},
	}})
	if err != nil || len(v6Decs) != 1 || v6Decs[0].Target != "2001:db8:dead:beef::/64" {
		t.Fatalf("IPv6 ban = (%+v, %v), want 2001:db8:dead:beef::/64", v6Decs, err)
	}

	// 2. Four non-spoofed IPv4 attackers in clean /24 -> consolidates to single /24 ban!
	clean24Decs, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "l7_flood",
		Category:  detect.CategoryL7Flood,
		Severity:  detect.SeverityCritical,
		ServiceID: "tcp:443",
		DstPort:   443,
		Transport: protocol.TransportTCP,
		Direction: protocol.DirectionIngress,
		Spoofed:   false,
		Sources: []netip.Addr{
			netip.MustParseAddr("198.51.100.10"),
			netip.MustParseAddr("198.51.100.11"),
			netip.MustParseAddr("198.51.100.12"),
			netip.MustParseAddr("198.51.100.13"),
		},
		Evidence: detect.Evidence{Confidence: 0.99, Summary: "botnet /24"},
	}})
	if err != nil || len(clean24Decs) != 1 || clean24Decs[0].Target != "198.51.100.0/24" {
		t.Fatalf("clean /24 expansion = (%+v, %v), want single 198.51.100.0/24", clean24Decs, err)
	}

	// 3. Four non-spoofed attackers in /24 containing whitelisted admin 203.0.113.5:
	// Guard MUST reject /24 and fall back safely to individual /32s!
	protected24Decs, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "l7_flood",
		Category:  detect.CategoryL7Flood,
		Severity:  detect.SeverityCritical,
		ServiceID: "tcp:443",
		DstPort:   443,
		Transport: protocol.TransportTCP,
		Direction: protocol.DirectionIngress,
		Spoofed:   false,
		Sources: []netip.Addr{
			netip.MustParseAddr("203.0.113.10"),
			netip.MustParseAddr("203.0.113.11"),
			netip.MustParseAddr("203.0.113.12"),
			netip.MustParseAddr("203.0.113.13"),
		},
		Evidence: detect.Evidence{Confidence: 0.99, Summary: "shared /24 with admin"},
	}})
	if err != nil || len(protected24Decs) != 4 {
		t.Fatalf("protected /24 fallback got (%d, %v), want 4 individual /32 bans", len(protected24Decs), err)
	}
	for _, d := range protected24Decs {
		if d.Target == "203.0.113.0/24" || d.Target == "203.0.113.5/32" {
			t.Fatalf("forbidden target banned: %s", d.Target)
		}
	}

	// 4. Spoofed finding with 4 hosts in same /24 MUST NEVER expand or ban IPs (LevelShield only).
	spoofDecs, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "udp_flood",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Spoofed:   true,
		Sources: []netip.Addr{
			netip.MustParseAddr("192.0.2.10"),
			netip.MustParseAddr("192.0.2.11"),
			netip.MustParseAddr("192.0.2.12"),
			netip.MustParseAddr("192.0.2.13"),
		},
		Evidence: detect.Evidence{Confidence: 0.99, Summary: "spoofed reflection"},
	}})
	if err != nil || len(spoofDecs) != 1 || spoofDecs[0].Level != respond.LevelShield {
		t.Fatalf("spoofed finding got (%+v, %v), want LevelShield with zero IP bans", spoofDecs, err)
	}
}

func TestPlayerShieldAndDisableSubnetExpansionProtectGamePlayers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clk := clock.NewManual(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), 1000)
	wl, err := whitelist.New(ctx, nil, clk)
	if err != nil {
		t.Fatalf("whitelist.New: %v", err)
	}
	if seedErr := wl.SeedFromInventory(ctx, discovery.Inventory{
		ActiveAdminIPs: []discovery.AdminSession{{IP: netip.MustParseAddr("192.0.2.1")}},
	}); seedErr != nil {
		t.Fatalf("SeedFromInventory: %v", seedErr)
	}

	be := newMemBackend()
	guard := firewall.NewGuard(be, wl, []uint16{22})
	if baseErr := guard.EnsureBase(ctx); baseErr != nil {
		t.Fatalf("EnsureBase: %v", baseErr)
	}
	eng, err := respond.NewEngine(respond.Options{Guard: guard, Whitelist: wl, Clock: clk})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.SetDisableSubnetExpansion(true)

	// 1. Proven active game player IP is shielded from traffic-detector bans.
	playerIP := netip.MustParseAddr("198.51.100.20")
	eng.ObserveActivePlayer(playerIP, clk.Now(), true)

	// 2. Four attackers in the same CGNAT /24 plus the active player IP:
	//    - playerIP MUST NOT be banned.
	//    - The 4 attackers MUST stay /32 (NO /24 subnet expansion!).
	decs, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "net_udp_flood",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources: []netip.Addr{
			playerIP,
			netip.MustParseAddr("198.51.100.31"),
			netip.MustParseAddr("198.51.100.32"),
			netip.MustParseAddr("198.51.100.33"),
			netip.MustParseAddr("198.51.100.34"),
		},
		Evidence:  detect.Evidence{Confidence: 1.0, Summary: "high-rate attacker IPs"},
		Timestamp: clk.Now(),
	}})
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(decs) != 4 {
		t.Fatalf("expected exactly 4 /32 bans (skipping proven player and disabling /24), got %d: %+v", len(decs), decs)
	}
	for _, d := range decs {
		if d.Target == "198.51.100.20/32" {
			t.Fatalf("proven active player was banned: %+v", d)
		}
		if d.Target == "198.51.100.0/24" {
			t.Fatalf("CGNAT /24 expansion occurred despite DisableSubnetExpansion=true: %+v", d)
		}
	}

	// 3. Revoking player shield (e.g. if player begins flooding) allows banning that IP.
	eng.RevokeActivePlayer(playerIP)
	decs2, err := eng.Handle(ctx, []detect.Finding{{
		Detector:  "net_udp_flood",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Sources:   []netip.Addr{playerIP},
		Evidence:  detect.Evidence{Confidence: 1.0, Summary: "revoked player flooding"},
		Timestamp: clk.Now(),
	}})
	if err != nil || len(decs2) != 1 || decs2[0].Target != "198.51.100.20/32" {
		t.Fatalf("expected revoked IP to be bannable, got (%+v, %v)", decs2, err)
	}
}
