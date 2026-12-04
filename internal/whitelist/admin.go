package whitelist

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/store"
)

// SeedFromInventory registers system entries from a discovery snapshot:
// host IPs, gateways, DNS servers, directly connected subnets, and active SSH
// admin sessions (never historical SuggestedAdminIPs). Active admin sessions have
// their LastSeen timestamp refreshed and persisted to bbolt so they survive reboots.
func (l *List) SeedFromInventory(ctx context.Context, inv discovery.Inventory) error {
	now := l.clk.Now().UTC()
	var persistAdmins []Entry

	l.mu.Lock()
	l.seedNetworkEntriesLocked(inv.Network, now)
	for _, admin := range inv.ActiveAdminIPs {
		addr := netx.NormalizeAddr(admin.IP)
		if !addr.IsValid() {
			continue
		}
		pfx := netip.PrefixFrom(addr, addr.BitLen())
		addedAt := now
		if prev, ok := l.items[pfx]; ok && !prev.AddedAt.IsZero() {
			addedAt = prev.AddedAt
		}
		entry := Entry{
			Prefix:    pfx,
			Source:    SourceSystemAdmin,
			Reason:    "active admin session (" + admin.Source + ")",
			Protected: true,
			AddedAt:   addedAt,
			LastSeen:  now,
		}
		l.insertLocked(entry)
		persistAdmins = append(persistAdmins, entry)
	}
	l.mu.Unlock()

	if l.st != nil {
		for _, entry := range persistAdmins {
			if err := l.st.PutJSON(ctx, store.BucketWhitelist, entry.Prefix.String(), entry); err != nil {
				return fmt.Errorf("persist admin whitelist entry %s: %w", entry.Prefix, err)
			}
		}
	}

	return nil
}

func (l *List) seedNetworkEntriesLocked(netInfo discovery.NetworkInfo, now time.Time) {
	addEphemeral := func(addr netip.Addr, src Source, reason string) {
		addr = netx.NormalizeAddr(addr)
		if !addr.IsValid() {
			return
		}
		pfx := netip.PrefixFrom(addr, addr.BitLen())
		l.insertLocked(Entry{
			Prefix:    pfx,
			Source:    src,
			Reason:    reason,
			Protected: true,
			AddedAt:   now,
			LastSeen:  now,
		})
	}

	for _, ip := range netInfo.HostIPs {
		addEphemeral(ip, SourceSystemHostIP, "host interface IP")
	}
	for _, gw := range netInfo.Gateways {
		addEphemeral(gw, SourceSystemGateway, "default gateway")
	}
	for _, dns := range netInfo.DNSServers {
		addEphemeral(dns, SourceSystemDNS, "configured DNS resolver")
	}
	for _, subnet := range netInfo.LocalSubnets {
		pfx := netx.CanonicalPrefix(subnet)
		if !pfx.IsValid() || pfx.Bits() == 0 {
			continue
		}
		l.insertLocked(Entry{
			Prefix:    pfx,
			Source:    SourceSystemLocalNet,
			Reason:    "directly connected local subnet",
			Protected: true,
			AddedAt:   now,
			LastSeen:  now,
		})
	}
}

// ValidateInstall enforces the initial-installation requirement that at least
// one active admin SSH session IP is present in the whitelist.
func (l *List) ValidateInstall() error {
	if err := l.ValidateStartup(); err != nil {
		return err
	}
	if status := l.CheckStartupAdmin(); !status.HasAdminEntry {
		return ErrNoAdminSession
	}
	return nil
}

// CheckStartupAdmin inspects whether at least one admin_session entry is present
// (either from a live SSH session or loaded from persisted storage after reboot).
func (l *List) CheckStartupAdmin() StartupStatus {
	l.mu.RLock()
	count := l.adminCountLocked()
	l.mu.RUnlock()

	if count > 0 {
		return StartupStatus{HasAdminEntry: true, AdminCount: count}
	}
	return StartupStatus{
		HasAdminEntry:          false,
		AdminCount:             0,
		ObserveOnlyRecommended: true,
		Warning:                "no admin IP in whitelist (no active SSH session and no persisted admin entry); starting in observe-only mode until an admin IP is whitelisted",
	}
}

// StaleAdminEntries returns admin_session entries that have not been observed
// for longer than defaults.AdminSessionStaleAfter so Adarga can propose their
// removal via Discord and operator CLI confirmation.
func (l *List) StaleAdminEntries(now time.Time) []Entry {
	l.mu.RLock()
	var stale []Entry
	for _, e := range l.items {
		if e.Source != SourceSystemAdmin {
			continue
		}
		seen := e.LastSeen
		if seen.IsZero() {
			seen = e.AddedAt
		}
		if now.Sub(seen) > defaults.AdminSessionStaleAfter {
			stale = append(stale, e)
		}
	}
	l.mu.RUnlock()

	slices.SortFunc(stale, func(a, b Entry) int {
		return a.Prefix.Compare(b.Prefix)
	})
	return stale
}

// RemoveAdmin removes a stale or retired admin_session entry when explicitly
// confirmed by the operator, refusing to remove the last remaining admin entry.
func (l *List) RemoveAdmin(ctx context.Context, pfx netip.Prefix, confirmed bool) error {
	return l.remove(ctx, pfx, confirmed)
}

func (l *List) remove(ctx context.Context, pfx netip.Prefix, confirmAdmin bool) error {
	pfx = netx.CanonicalPrefix(pfx)
	if !pfx.IsValid() {
		return fmt.Errorf("%w: %v", ErrInvalidPrefix, pfx)
	}

	l.mu.Lock()
	existing, exists := l.items[pfx]
	if exists && existing.Protected {
		if existing.Source != SourceSystemAdmin {
			l.mu.Unlock()
			return fmt.Errorf("%w: %s (%s)", ErrProtectedEntry, pfx, existing.Source)
		}
		if !confirmAdmin {
			l.mu.Unlock()
			return fmt.Errorf("%w: %s", ErrAdminRemovalConfirmation, pfx)
		}
		if l.adminCountLocked() <= 1 {
			l.mu.Unlock()
			return fmt.Errorf("%w: %s", ErrLastAdminEntry, pfx)
		}
	}
	if exists {
		delete(l.items, pfx)
		l.table.Delete(pfx)
	}
	l.mu.Unlock()

	if l.st != nil {
		if err := l.st.Delete(ctx, store.BucketWhitelist, pfx.String()); err != nil {
			return fmt.Errorf("delete whitelist entry %s: %w", pfx, err)
		}
	}

	return nil
}

func (l *List) adminCountLocked() int {
	n := 0
	for _, e := range l.items {
		if e.Source == SourceSystemAdmin {
			n++
		}
	}
	return n
}
