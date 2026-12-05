package respond

import (
	"net/netip"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

const (
	// playerTrustMinCleanTicks requires 15 seconds of clean, normal-rate gameplay
	// before marking an IP as a Proven Active Player protected from traffic bans.
	playerTrustMinCleanTicks = 15
	// playerTrustIdleTTL expires inactive player trust entries automatically so
	// reassigned dynamic ISP IPs do not retain stale immunity indefinitely.
	playerTrustIdleTTL = 10 * time.Minute
	// MaxLegitPlayerPPS is the ceiling below which a single IP on a game port is
	// considered clean gameplay (100Hz CS 1.6 / CS2 / Rust / MC / WoW <= ~180 PPS).
	MaxLegitPlayerPPS = 180
)

type playerRecord struct {
	cleanTicks uint32
	lastSeen   time.Time
}

// PlayerShield tracks currently connected legitimate game players in a bounded
// LRU so real-time volumetric or game-query mitigation never disconnects active
// players while still revoking immunity immediately if an IP floods.
type PlayerShield struct {
	mu    sync.Mutex
	store lru.Store[netip.Addr, playerRecord]
}

// NewPlayerShield constructs a bounded-memory Active Player Shield.
func NewPlayerShield() *PlayerShield {
	st, _ := lru.New[netip.Addr, playerRecord](defaults.MaxReputationEntries, nil) //nolint:errcheck // Constant > 0.
	return &PlayerShield{store: st}
}

// ObserveClean records one clean normal-rate gameplay tick for ip.
// When instant is true (e.g. established TCP game session on Minecraft/WoW),
// trust is granted immediately.
func (p *PlayerShield) ObserveClean(ip netip.Addr, now time.Time, instant bool) {
	if p == nil {
		return
	}
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() || ip.IsLoopback() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.store.Update(ip, func(cur playerRecord, exists bool) playerRecord {
		if !exists || now.Sub(cur.lastSeen) > playerTrustIdleTTL {
			ticks := uint32(1)
			if instant {
				ticks = playerTrustMinCleanTicks
			}
			return playerRecord{cleanTicks: ticks, lastSeen: now}
		}
		next := cur.cleanTicks + 1
		if instant && next < playerTrustMinCleanTicks {
			next = playerTrustMinCleanTicks
		}
		return playerRecord{cleanTicks: next, lastSeen: now}
	})
}

// Revoke immediately removes trust for ip (e.g. if the IP begins flooding
// above MaxLegitPlayerPPS or launching confirmed SSH/Web brute force).
func (p *PlayerShield) Revoke(ip netip.Addr) {
	if p == nil {
		return
	}
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() {
		return
	}
	p.mu.Lock()
	p.store.Delete(ip)
	p.mu.Unlock()
}

// IsProtected reports whether ip is currently a proven active player.
func (p *PlayerShield) IsProtected(ip netip.Addr, now time.Time) bool {
	if p == nil {
		return false
	}
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, ok := p.store.Get(ip)
	if !ok || now.Sub(rec.lastSeen) > playerTrustIdleTTL {
		return false
	}
	return rec.cleanTicks >= playerTrustMinCleanTicks
}

// ActiveCount returns the number of currently tracked player entries in the LRU.
func (p *PlayerShield) ActiveCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.store.Len()
}
