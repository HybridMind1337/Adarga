// Package firewall defines the pluggable packet-filtering Backend interface,
// factory registry, safety Guard (enforcing whitelist, SSH protection, mandatory
// kernel TTLs, and owned-only tables/chains), and nftables + iptables+ipset backends.
package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

var (
	// ErrWhitelistedTarget is returned when a rule targets or overlaps any whitelisted IP/CIDR.
	ErrWhitelistedTarget = errors.New("firewall: target is protected by whitelist")
	// ErrSSHLockoutRisk is returned when a rule could sever operator SSH access.
	ErrSSHLockoutRisk = errors.New("firewall: rule rejected to prevent SSH lockout")
	// ErrInvalidTTL is returned when a rule has a zero or negative TTL (fail-open requires TTL > 0).
	ErrInvalidTTL = errors.New("firewall: rule TTL must be positive")
	// ErrTTLTooLong is returned when a rule TTL exceeds defaults.MaxRuleTTL.
	ErrTTLTooLong = errors.New("firewall: rule TTL exceeds maximum allowed ceiling")
	// ErrBroadRuleForbidden is returned when a drop rule attempts to block /0 (all traffic).
	ErrBroadRuleForbidden = errors.New("firewall: zero-length prefix (/0) drop rule is forbidden")
	// ErrInvalidDirection is returned when Direction is neither ingress nor egress.
	ErrInvalidDirection = errors.New("firewall: invalid rule direction")
	// ErrInvalidRule is returned when required rule fields are missing or inconsistent.
	ErrInvalidRule = errors.New("firewall: invalid rule")
	// ErrNoBackendAvailable is returned when neither nftables nor iptables+ipset is usable.
	ErrNoBackendAvailable = errors.New("firewall: no supported firewall backend available")
)

// Action identifies the kernel filtering action enforced by a firewall backend.
type Action uint8

const (
	ActionDrop Action = iota + 1
	ActionRateLimit
	ActionSynProxy
)

// String returns the canonical action label.
func (a Action) String() string {
	switch a {
	case ActionDrop:
		return "drop"
	case ActionRateLimit:
		return "rate_limit"
	case ActionSynProxy:
		return "synproxy"
	default:
		return fmt.Sprintf("action(%d)", uint8(a))
	}
}

// MarshalText serializes Action as text.
func (a Action) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

// UnmarshalText decodes Action from text.
func (a *Action) UnmarshalText(text []byte) error {
	switch string(text) {
	case "drop":
		*a = ActionDrop
	case "rate_limit":
		*a = ActionRateLimit
	case "synproxy":
		*a = ActionSynProxy
	default:
		return fmt.Errorf("unknown firewall action %q", string(text))
	}
	return nil
}

// Rule describes a single time-bounded firewall action owned exclusively by Adarga.
type Rule struct {
	ID            string             `json:"id"`
	Action        Action             `json:"action"`
	Direction     protocol.Direction `json:"direction"`
	Prefix        netip.Prefix       `json:"prefix,omitzero"`
	DstPort       uint16             `json:"dst_port,omitempty"`
	ContainerPort uint16             `json:"container_port,omitempty"`
	Transport     protocol.Transport `json:"transport"`
	RatePPS       uint32             `json:"rate_pps,omitempty"`
	Burst         uint32             `json:"burst,omitempty"`
	TTL           time.Duration      `json:"ttl"`
	Reason        string             `json:"reason"`
	CreatedAt     time.Time          `json:"created_at"`
}

// ExpiresAt computes the wall-clock expiration timestamp for persistence and display.
func (r Rule) ExpiresAt() time.Time {
	return r.CreatedAt.Add(r.TTL)
}

// Backend is implemented by each Linux packet-filtering engine (nftables, iptables+ipset).
// Implementations MUST operate strictly inside Adarga-owned tables/chains/sets and
// NEVER delete or overwrite foreign rules (Safety Invariant #7).
type Backend interface {
	Name() string
	Available(ctx context.Context) (bool, error)
	EnsureBase(ctx context.Context) error
	SyncWhitelist(ctx context.Context, prefixes []netip.Prefix) error
	Reconcile(ctx context.Context, desired []Rule) error
	Apply(ctx context.Context, rule Rule) error
	Remove(ctx context.Context, ruleID string) error
	List(ctx context.Context) ([]Rule, error)
	FlushOwned(ctx context.Context) error
	Close() error
}

// Factory creates a stateless Backend instance.
type Factory func() Backend

var (
	factoriesMu sync.RWMutex
	factories   []Factory
)

// Register adds a stateless firewall backend factory to the registry.
func Register(f Factory) {
	if f == nil {
		return
	}
	factoriesMu.Lock()
	defer factoriesMu.Unlock()
	factories = append(factories, f)
}

// NewBackends instantiates all registered firewall backends.
func NewBackends() []Backend {
	factoriesMu.RLock()
	snap := make([]Factory, len(factories))
	copy(snap, factories)
	factoriesMu.RUnlock()

	out := make([]Backend, 0, len(snap))
	for _, f := range snap {
		if b := f(); b != nil {
			out = append(out, b)
		}
	}
	return out
}

// SelectBackend picks the first available backend in priority order (nftables before iptables+ipset).
func SelectBackend(ctx context.Context) (Backend, error) {
	backends := NewBackends()
	for _, preferred := range []string{"nftables", "iptables+ipset"} {
		for _, b := range backends {
			if b.Name() != preferred {
				continue
			}
			ok, err := b.Available(ctx)
			if err == nil && ok {
				return b, nil
			}
		}
	}
	return nil, ErrNoBackendAvailable
}
