package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"sync"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

// Guard wraps a Backend and unconditionally enforces Adarga's non-negotiable
// safety invariants before any rule can reach the kernel:
//   - Safety #1: Whitelisted IPs/CIDRs (and overlapping supernets) are never banned,
//     and are synced directly into kernel allow sets (adarga_allow_v4/v6).
//   - Safety #2: Broad/port-wide rules cannot lock the operator out of detected SSH ports.
//   - Safety #3: Every rule has 0 < TTL <= defaults.MaxRuleTTL (fail-open).
type Guard struct {
	backend Backend
	wl      *whitelist.List

	mu             sync.RWMutex
	sshPorts       map[uint16]struct{}
	gamePorts      map[uint16]struct{}
	observeOnly    bool
	startupWarning string
}

// NewGuard constructs a safety Guard around backend using wl and initial SSH ports.
func NewGuard(backend Backend, wl *whitelist.List, sshPorts []uint16) *Guard {
	ports := make(map[uint16]struct{}, len(sshPorts))
	for _, p := range sshPorts {
		if p > 0 {
			ports[p] = struct{}{}
		}
	}

	return &Guard{
		backend:   backend,
		wl:        wl,
		sshPorts:  ports,
		gamePorts: make(map[uint16]struct{}),
	}
}

// SetGamePorts updates the set of actively discovered multiplayer game server
// ports (TCP and UDP: CS 1.6, CS2, Rust, Minecraft, WoW, FiveM, Pterodactyl)
// that must never receive blind port-wide rate-limit or drop rules.
func (g *Guard) SetGamePorts(ports []uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()

	clear(g.gamePorts)
	for _, p := range ports {
		if p > 0 {
			g.gamePorts[p] = struct{}{}
		}
	}
}

// SetSSHPorts updates the set of actively discovered SSH listening ports protected
// from broad lockout rules (Safety Invariant #2).
func (g *Guard) SetSSHPorts(ports []uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()

	clear(g.sshPorts)
	for _, p := range ports {
		if p > 0 {
			g.sshPorts[p] = struct{}{}
		}
	}
}

// ObserveOnly reports whether Guard is currently running in observe-only mode
// (e.g. no firewall backend available or no admin IP present at startup).
func (g *Guard) ObserveOnly() bool {
	if g.backend == nil {
		return true
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.observeOnly
}

// SetObserveOnly toggles observe-only mode explicitly.
func (g *Guard) SetObserveOnly(v bool) {
	g.mu.Lock()
	g.observeOnly = v
	g.mu.Unlock()
}

// StartupWarning returns any non-fatal warning generated during EnsureBase
// (e.g. entering ObserveOnly because no admin IP was present).
func (g *Guard) StartupWarning() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.startupWarning
}

// Name returns the wrapped backend's name.
func (g *Guard) Name() string {
	if g.backend == nil {
		return "observe-only"
	}
	return g.backend.Name()
}

// EnsureBase validates startup invariants, initializes Adarga-owned tables/chains,
// and syncs whitelist entries into kernel allow sets. If no admin entry exists
// (e.g. fresh reboot without prior persisted admin), Guard enters ObserveOnly
// mode with a clear warning instead of refusing to start.
func (g *Guard) EnsureBase(ctx context.Context) error {
	if g.wl != nil {
		if err := g.wl.ValidateStartup(); err != nil {
			return fmt.Errorf("firewall startup safety check: %w", err)
		}
		if status := g.wl.CheckStartupAdmin(); status.ObserveOnlyRecommended {
			g.mu.Lock()
			g.observeOnly = true
			g.startupWarning = status.Warning
			g.mu.Unlock()
			return nil
		}
	}
	if g.backend == nil {
		return nil
	}
	if err := g.backend.EnsureBase(ctx); err != nil {
		return err
	}
	return g.SyncWhitelist(ctx)
}

// SyncWhitelist pushes the current whitelist into the backend's kernel allow sets
// (adarga_allow_v4 and adarga_allow_v6) so whitelisted traffic bypasses all
// Adarga drop, rate-limit, and synproxy rules.
func (g *Guard) SyncWhitelist(ctx context.Context) error {
	if g.backend == nil || g.wl == nil {
		return nil
	}
	return g.backend.SyncWhitelist(ctx, g.wl.Prefixes())
}

// Validate checks rule against all safety invariants without modifying the kernel.
func (g *Guard) Validate(rule Rule) error {
	if rule.Direction != protocol.DirectionIngress && rule.Direction != protocol.DirectionEgress {
		return fmt.Errorf("%w: %v", ErrInvalidDirection, rule.Direction)
	}
	if rule.TTL <= 0 {
		return fmt.Errorf("%w: %v", ErrInvalidTTL, rule.TTL)
	}
	if rule.TTL > defaults.MaxRuleTTL {
		return fmt.Errorf("%w: %v > %v", ErrTTLTooLong, rule.TTL, defaults.MaxRuleTTL)
	}

	if err := g.validateActionFields(rule); err != nil {
		return err
	}
	if err := g.validateWhitelist(rule); err != nil {
		return err
	}
	if err := g.validateSSHLockout(rule); err != nil {
		return err
	}
	return g.validateGamePortSafety(rule)
}

// Apply validates rule against all safety invariants and forwards it to the backend.
func (g *Guard) Apply(ctx context.Context, rule Rule) error {
	if rule.Prefix.IsValid() {
		rule.Prefix = netx.CanonicalPrefix(rule.Prefix)
	}
	if err := g.Validate(rule); err != nil {
		return err
	}
	if g.ObserveOnly() {
		return nil
	}

	return g.backend.Apply(ctx, rule)
}

// Remove removes an owned rule by ID.
func (g *Guard) Remove(ctx context.Context, ruleID string) error {
	if g.backend == nil {
		return nil
	}
	return g.backend.Remove(ctx, ruleID)
}

// List returns active Adarga-owned rules from the backend.
func (g *Guard) List(ctx context.Context) ([]Rule, error) {
	if g.backend == nil {
		return nil, nil
	}
	return g.backend.List(ctx)
}

// Reconcile validates every desired rule (dropping any unsafe rule rather than
// installing it), reconciles kernel state with the filtered desired set, and
// syncs kernel allow sets.
func (g *Guard) Reconcile(ctx context.Context, desired []Rule) error {
	if g.wl != nil {
		if err := g.wl.ValidateStartup(); err != nil {
			return fmt.Errorf("firewall reconcile safety check: %w", err)
		}
		if status := g.wl.CheckStartupAdmin(); status.ObserveOnlyRecommended {
			g.mu.Lock()
			g.observeOnly = true
			g.startupWarning = status.Warning
			g.mu.Unlock()
			return nil
		}
	}
	if g.ObserveOnly() {
		return nil
	}

	safe := make([]Rule, 0, len(desired))
	for _, r := range desired {
		if r.Prefix.IsValid() {
			r.Prefix = netx.CanonicalPrefix(r.Prefix)
		}
		if err := g.Validate(r); err != nil {
			continue
		}
		safe = append(safe, r)
	}

	if err := g.backend.Reconcile(ctx, safe); err != nil {
		return err
	}
	return g.SyncWhitelist(ctx)
}

// FlushOwned immediately removes every rule, chain, table, and set created by
// Adarga while leaving all foreign rules untouched (Safety Invariants #5 & #7).
func (g *Guard) FlushOwned(ctx context.Context) error {
	if g.backend == nil {
		return nil
	}
	return g.backend.FlushOwned(ctx)
}

// Close closes the underlying backend.
func (g *Guard) Close() error {
	if g.backend == nil {
		return nil
	}
	return g.backend.Close()
}

func (g *Guard) validateActionFields(rule Rule) error {
	switch rule.Action {
	case ActionDrop:
		if !rule.Prefix.IsValid() {
			return fmt.Errorf("%w: drop rule requires valid prefix", ErrInvalidRule)
		}
		if rule.Prefix.Bits() == 0 {
			return fmt.Errorf("%w: %s", ErrBroadRuleForbidden, rule.Prefix)
		}
	case ActionRateLimit:
		if rule.RatePPS == 0 {
			return fmt.Errorf("%w: rate-limit requires rate_pps > 0", ErrInvalidRule)
		}
		if !rule.Prefix.IsValid() && rule.DstPort == 0 {
			return fmt.Errorf("%w: rate-limit requires prefix or dst_port", ErrInvalidRule)
		}
		if !rule.Prefix.IsValid() && rule.Transport == protocol.TransportUDP {
			return fmt.Errorf("%w: port-wide UDP rate-limit forbidden (protects multiplexed game players on UDP:%d)", ErrBroadRuleForbidden, rule.DstPort)
		}
	case ActionSynProxy:
		if rule.DstPort == 0 || rule.Transport != protocol.TransportTCP {
			return fmt.Errorf("%w: synproxy requires TCP dst_port > 0", ErrInvalidRule)
		}
	default:
		return fmt.Errorf("%w: unknown action %v", ErrInvalidRule, rule.Action)
	}

	return nil
}

func (g *Guard) validateWhitelist(rule Rule) error {
	if g.wl == nil || !rule.Prefix.IsValid() {
		return nil
	}
	if entry, protected := g.wl.ContainsPrefix(rule.Prefix); protected {
		return fmt.Errorf("%w: %s overlaps %s (%s)", ErrWhitelistedTarget, rule.Prefix, entry.Prefix, entry.Source)
	}
	return nil
}

func (g *Guard) validateSSHLockout(rule Rule) error {
	if rule.Direction != protocol.DirectionIngress {
		return nil
	}

	g.mu.RLock()
	_, isSSHPort := g.sshPorts[rule.DstPort]
	g.mu.RUnlock()

	if !isSSHPort {
		return nil
	}

	// Never allow port-wide drops, broad CIDR bans, rate-limits, or synproxy
	// on an active SSH port (Safety Invariant #2). Single-subscriber bans
	// (IPv4 /32 or IPv6 /64../128) against brute-forcers remain permitted.
	if !rule.Prefix.IsValid() || !isSingleSubscriberPrefix(rule.Prefix) {
		return fmt.Errorf("%w: broad %s rule on SSH port %d", ErrSSHLockoutRisk, rule.Action, rule.DstPort)
	}
	if rule.Action == ActionSynProxy {
		return fmt.Errorf("%w: synproxy forbidden on SSH port %d", ErrSSHLockoutRisk, rule.DstPort)
	}

	return nil
}

func (g *Guard) validateGamePortSafety(rule Rule) error {
	if rule.DstPort == 0 || rule.Prefix.IsValid() {
		return nil
	}
	g.mu.RLock()
	_, isGamePort := g.gamePorts[rule.DstPort]
	g.mu.RUnlock()
	if !isGamePort {
		return nil
	}
	if rule.Action == ActionRateLimit || rule.Action == ActionDrop {
		return fmt.Errorf("%w: port-wide %s forbidden on protected game port %d", ErrBroadRuleForbidden, rule.Action, rule.DstPort)
	}
	return nil
}

func isSingleSubscriberPrefix(pfx netip.Prefix) bool {
	if !pfx.IsValid() {
		return false
	}
	if pfx.Addr().Is4() {
		return pfx.Bits() == pfx.Addr().BitLen()
	}
	return pfx.Bits() >= defaults.IPv6MinBanPrefixBits
}
