// Package whitelist implements Adarga's safety-critical protected IP/CIDR list
// backed by a bart radix trie. System entries (loopback, host IPs, gateways,
// DNS servers, admin SSH sessions, and locally connected subnets) are protected
// and synced into kernel allow sets (Safety Invariant #1).
package whitelist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gaissmai/bart"
	bolt "go.etcd.io/bbolt"

	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/store"
)

var (
	// ErrProtectedEntry is returned when attempting to remove a system-protected entry.
	ErrProtectedEntry = errors.New("whitelist: cannot remove system-protected entry")
	// ErrInvalidPrefix is returned when an invalid or zero-length prefix is supplied.
	ErrInvalidPrefix = errors.New("whitelist: invalid prefix")
	// ErrValidationFailed is returned if mandatory loopback invariants are violated.
	ErrValidationFailed = errors.New("whitelist: startup validation failed")
	// ErrNoAdminSession is returned during initial install if no active admin SSH session is detected.
	ErrNoAdminSession = errors.New("whitelist: active admin session required during installation")
	// ErrLastAdminEntry is returned when attempting to remove the final remaining admin entry.
	ErrLastAdminEntry = errors.New("whitelist: cannot remove the last remaining admin entry")
	// ErrAdminRemovalConfirmation is returned when removing an admin entry without explicit confirmation.
	ErrAdminRemovalConfirmation = errors.New("whitelist: explicit confirmation required to remove admin entry")
)

// Entry represents a single whitelisted IP or CIDR prefix.
type Entry struct {
	Prefix    netip.Prefix `json:"prefix"`
	Source    Source       `json:"source"`
	Reason    string       `json:"reason"`
	Protected bool         `json:"protected"`
	AddedAt   time.Time    `json:"added_at"`
	LastSeen  time.Time    `json:"last_seen,omitzero"`
}

// StartupStatus summarizes admin-whitelist readiness during normal daemon startup.
// Missing admin entries NEVER abort startup; instead Adarga enters ObserveOnly mode
// and emits a Discord warning until an admin IP is confirmed.
type StartupStatus struct {
	HasAdminEntry          bool
	AdminCount             int
	ObserveOnlyRecommended bool
	Warning                string
}

// List is a thread-safe, O(1) prefix-lookup whitelist backed by bart.Table.
type List struct {
	mu    sync.RWMutex
	table *bart.Table[Entry]
	items map[netip.Prefix]Entry
	st    *store.Store
	clk   clock.Clock
}

// New initializes a List seeded with immutable loopback prefixes and loads any
// persisted operator and admin_session entries from st (if non-nil).
func New(ctx context.Context, st *store.Store, clk clock.Clock) (*List, error) {
	if clk == nil {
		clk = clock.NewReal()
	}

	l := &List{
		table: new(bart.Table[Entry]),
		items: make(map[netip.Prefix]Entry),
		st:    st,
		clk:   clk,
	}

	now := clk.Now().UTC()
	for _, raw := range []string{"127.0.0.0/8", "::1/128"} {
		pfx := netip.MustParsePrefix(raw)
		l.insertLocked(Entry{
			Prefix:    pfx,
			Source:    SourceSystemLoopback,
			Reason:    "mandatory loopback protection",
			Protected: true,
			AddedAt:   now,
			LastSeen:  now,
		})
	}

	if st != nil {
		if err := l.loadFromStore(ctx); err != nil {
			return nil, err
		}
	}

	return l, nil
}

// ValidateStartup verifies mandatory loopback invariants are intact before
// daemon operation begins. Missing admin entries do NOT fail normal startup
// (use CheckStartupAdmin to decide ObserveOnly mode, or ValidateInstall during install).
func (l *List) ValidateStartup() error {
	for _, must := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")} {
		if _, ok := l.ContainsAddr(must); !ok {
			return fmt.Errorf("%w: loopback %s is not protected", ErrValidationFailed, must)
		}
	}

	return nil
}

// Add inserts an operator-managed prefix into the whitelist and persists it to bbolt.
func (l *List) Add(ctx context.Context, pfx netip.Prefix, reason string) error {
	pfx = netx.CanonicalPrefix(pfx)
	if !pfx.IsValid() || pfx.Bits() == 0 {
		return fmt.Errorf("%w: %v", ErrInvalidPrefix, pfx)
	}

	now := l.clk.Now().UTC()
	entry := Entry{
		Prefix:    pfx,
		Source:    SourceOperator,
		Reason:    reason,
		Protected: false,
		AddedAt:   now,
		LastSeen:  now,
	}

	l.mu.Lock()
	if existing, ok := l.items[pfx]; ok && existing.Protected {
		l.mu.Unlock()
		return nil
	}
	l.mu.Unlock()

	if l.st != nil {
		if err := l.st.PutJSON(ctx, store.BucketWhitelist, pfx.String(), entry); err != nil {
			return fmt.Errorf("persist whitelist entry %s: %w", pfx, err)
		}
	}

	l.mu.Lock()
	l.insertLocked(entry)
	l.mu.Unlock()

	return nil
}

// Remove deletes an operator-added prefix. System entries are rejected; admin
// entries require explicit confirmation via RemoveAdmin and the last admin entry
// can never be removed.
func (l *List) Remove(ctx context.Context, pfx netip.Prefix) error {
	return l.remove(ctx, pfx, false)
}

// ContainsAddr reports whether addr is covered by any whitelisted prefix.
func (l *List) ContainsAddr(addr netip.Addr) (Entry, bool) {
	addr = netx.NormalizeAddr(addr)
	if !addr.IsValid() {
		return Entry{}, false
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	return l.table.Lookup(addr)
}

// ContainsPrefix reports whether pfx matches OR overlaps ANY whitelisted prefix
// (blocking e.g. banning /24 when a whitelisted admin /32 lies inside it).
func (l *List) ContainsPrefix(pfx netip.Prefix) (Entry, bool) {
	pfx = netx.CanonicalPrefix(pfx)
	if !pfx.IsValid() {
		return Entry{}, false
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	if entry, ok := l.table.LookupPrefix(pfx); ok {
		return entry, true
	}
	if l.table.OverlapsPrefix(pfx) {
		for existingPfx, entry := range l.items {
			if pfx.Overlaps(existingPfx) {
				return entry, true
			}
		}
	}

	return Entry{}, false
}

// Entries returns a deterministic sorted snapshot of all whitelist entries.
func (l *List) Entries() []Entry {
	l.mu.RLock()
	out := make([]Entry, 0, len(l.items))
	for _, e := range l.items {
		out = append(out, e)
	}
	l.mu.RUnlock()

	slices.SortFunc(out, func(a, b Entry) int {
		return a.Prefix.Compare(b.Prefix)
	})

	return out
}

// Prefixes returns a deterministic sorted list of all whitelisted prefixes
// suitable for syncing into kernel allow sets (adarga_allow_v4 / adarga_allow_v6).
func (l *List) Prefixes() []netip.Prefix {
	entries := l.Entries()
	out := make([]netip.Prefix, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Prefix)
	}
	return out
}

func (l *List) insertLocked(e Entry) {
	l.items[e.Prefix] = e
	l.table.Insert(e.Prefix, e)
}

func (l *List) loadFromStore(ctx context.Context) error {
	return l.st.View(ctx, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(store.BucketWhitelist))
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var e Entry
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("unmarshal whitelist entry: %w", err)
			}
			e.Prefix = netx.CanonicalPrefix(e.Prefix)
			if !e.Prefix.IsValid() || e.Prefix.Bits() == 0 {
				return nil
			}
			if existing, ok := l.items[e.Prefix]; ok && existing.Protected {
				return nil
			}
			l.insertLocked(e)
			return nil
		})
	})
}
