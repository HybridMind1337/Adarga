package whitelist_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

func TestWhitelistProtectionAndOverlap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clk := clock.NewManual(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), 1000)
	dbPath := filepath.Join(t.TempDir(), "adarga.db")

	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	wl, err := whitelist.New(ctx, st, clk)
	if err != nil {
		t.Fatalf("whitelist.New: %v", err)
	}

	// Normal startup without admin succeeds, recommending ObserveOnly; install requires admin.
	if valErr := wl.ValidateStartup(); valErr != nil {
		t.Fatalf("ValidateStartup should pass with loopback only: %v", valErr)
	}
	if instErr := wl.ValidateInstall(); !errors.Is(instErr, whitelist.ErrNoAdminSession) {
		t.Fatalf("ValidateInstall without admin = %v, want ErrNoAdminSession", instErr)
	}
	if status := wl.CheckStartupAdmin(); !status.ObserveOnlyRecommended || status.HasAdminEntry {
		t.Fatalf("CheckStartupAdmin = %+v, want ObserveOnlyRecommended=true", status)
	}

	if seedErr := wl.SeedFromInventory(ctx, discovery.Inventory{
		Network: discovery.NetworkInfo{
			HostIPs:      []netip.Addr{netip.MustParseAddr("198.51.100.10")},
			Gateways:     []netip.Addr{netip.MustParseAddr("198.51.100.1")},
			DNSServers:   []netip.Addr{netip.MustParseAddr("1.1.1.1")},
			LocalSubnets: []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")},
		},
		ActiveAdminIPs: []discovery.AdminSession{
			{IP: netip.MustParseAddr("203.0.113.50"), Source: "sshd_ancestor_socket"},
		},
		SuggestedAdminIPs: []discovery.AdminSession{
			{IP: netip.MustParseAddr("203.0.113.99"), Source: "auth_log_history"},
		},
	}); seedErr != nil {
		t.Fatalf("SeedFromInventory: %v", seedErr)
	}

	if instErr := wl.ValidateInstall(); instErr != nil {
		t.Fatalf("ValidateInstall with admin failed: %v", instErr)
	}

	// Historical auth-log suggestion MUST NOT be auto-whitelisted.
	if _, ok := wl.ContainsAddr(netip.MustParseAddr("203.0.113.99")); ok {
		t.Fatal("SuggestedAdminIPs must never be auto-whitelisted")
	}

	// Supernet /24 containing admin /32 MUST be detected as overlapping!
	if entry, ok := wl.ContainsPrefix(netip.MustParsePrefix("203.0.113.0/24")); !ok || entry.Source != whitelist.SourceSystemAdmin {
		t.Fatalf("expected /24 overlap with admin IP, got (%+v, %v)", entry, ok)
	}

	// Loopback cannot be removed.
	if rmErr := wl.Remove(ctx, netip.MustParsePrefix("127.0.0.0/8")); !errors.Is(rmErr, whitelist.ErrProtectedEntry) {
		t.Fatalf("removing loopback returned %v, want ErrProtectedEntry", rmErr)
	}

	// Operator entry persists across reload and can be removed.
	opPfx := netip.MustParsePrefix("192.0.2.0/24")
	if addErr := wl.Add(ctx, opPfx, "monitoring host"); addErr != nil {
		t.Fatalf("Add: %v", addErr)
	}

	// Simulate reboot: reload from bbolt with NO active SSH session — persisted admin MUST survive!
	wl2, err := whitelist.New(ctx, st, clk)
	if err != nil {
		t.Fatalf("reload whitelist.New: %v", err)
	}
	if _, ok := wl2.ContainsAddr(netip.MustParseAddr("192.0.2.42")); !ok {
		t.Fatal("persisted operator prefix missing after reload")
	}
	if status := wl2.CheckStartupAdmin(); !status.HasAdminEntry || status.ObserveOnlyRecommended {
		t.Fatalf("persisted admin entry must survive reboot, got %+v", status)
	}
	if rmErr := wl2.Remove(ctx, opPfx); rmErr != nil {
		t.Fatalf("Remove operator entry: %v", rmErr)
	}
	if _, ok := wl2.ContainsAddr(netip.MustParseAddr("192.0.2.42")); ok {
		t.Fatal("operator prefix still present after removal")
	}
}

func TestAdminSessionRefreshStalenessAndLastAdminGuard(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	start := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	clk := clock.NewManual(start, 1000)
	dbPath := filepath.Join(t.TempDir(), "adarga.db")

	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	wl, err := whitelist.New(ctx, st, clk)
	if err != nil {
		t.Fatalf("whitelist.New: %v", err)
	}

	admin1 := netip.MustParseAddr("203.0.113.10")
	admin2 := netip.MustParseAddr("203.0.113.20")

	if seedErr := wl.SeedFromInventory(ctx, discovery.Inventory{
		ActiveAdminIPs: []discovery.AdminSession{
			{IP: admin1, Source: "who"},
			{IP: admin2, Source: "who"},
		},
	}); seedErr != nil {
		t.Fatalf("seed 2 admins: %v", seedErr)
	}

	// Advance past stale threshold, refreshing only admin2.
	clk.Advance(defaults.AdminSessionStaleAfter + 24*time.Hour)
	if seedErr := wl.SeedFromInventory(ctx, discovery.Inventory{
		ActiveAdminIPs: []discovery.AdminSession{
			{IP: admin2, Source: "sshd_ancestor_socket"},
		},
	}); seedErr != nil {
		t.Fatalf("refresh admin2: %v", seedErr)
	}

	stale := wl.StaleAdminEntries(clk.Now())
	if len(stale) != 1 || stale[0].Prefix != netip.MustParsePrefix("203.0.113.10/32") {
		t.Fatalf("StaleAdminEntries = %+v, want only admin1", stale)
	}

	// Removing admin1 without confirmation MUST fail.
	if rmErr := wl.RemoveAdmin(ctx, netip.MustParsePrefix("203.0.113.10/32"), false); !errors.Is(rmErr, whitelist.ErrAdminRemovalConfirmation) {
		t.Fatalf("unconfirmed admin remove = %v, want ErrAdminRemovalConfirmation", rmErr)
	}

	// Confirmed removal of stale admin1 succeeds because admin2 remains.
	if rmErr := wl.RemoveAdmin(ctx, netip.MustParsePrefix("203.0.113.10/32"), true); rmErr != nil {
		t.Fatalf("confirmed stale admin1 remove failed: %v", rmErr)
	}

	// Attempting to remove the LAST remaining admin (admin2) MUST ALWAYS fail, even with confirmation!
	if rmErr := wl.RemoveAdmin(ctx, netip.MustParsePrefix("203.0.113.20/32"), true); !errors.Is(rmErr, whitelist.ErrLastAdminEntry) {
		t.Fatalf("removing last admin = %v, want ErrLastAdminEntry", rmErr)
	}
}
