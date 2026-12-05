package respond

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
)

// GeoShieldPolicy defines a temporary, fail-open GeoIP/ASN emergency shield.
// While active, only IPs matching AllowedCountries or AllowedASNs (plus
// whitelisted IPs, private/local subnets, and connected active players) are
// exempt from short fail-open throttling/blocking when sending high traffic.
type GeoShieldPolicy struct {
	Active           bool      `json:"active"`
	AllowedCountries []string  `json:"allowed_countries,omitempty"`
	AllowedASNs      []uint32  `json:"allowed_asns,omitempty"`
	ExpiresAt        time.Time `json:"expires_at,omitzero"`
	IssuedBy         string    `json:"issued_by,omitempty"`
	Reason           string    `json:"reason,omitempty"`
}

// GeoShield evaluates whether an active fail-open GeoIP/ASN policy permits a
// source IP. It always fails open after ExpiresAt or when unconfigured.
type GeoShield struct {
	mu        sync.RWMutex
	policy    GeoShieldPolicy
	countries map[string]struct{}
	asns      map[uint32]struct{}
}

// NewGeoShield constructs an inactive GeoShield evaluator.
func NewGeoShield() *GeoShield {
	return &GeoShield{
		countries: make(map[string]struct{}),
		asns:      make(map[uint32]struct{}),
	}
}

// Set updates the active policy, normalizing country codes and clamping TTL.
func (g *GeoShield) Set(p GeoShieldPolicy, now time.Time) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	clear(g.countries)
	clear(g.asns)

	if !p.Active || !p.ExpiresAt.After(now) || (len(p.AllowedCountries) == 0 && len(p.AllowedASNs) == 0) {
		g.policy = GeoShieldPolicy{}
		return
	}

	maxExp := now.Add(defaults.GeoShieldMaxTTL)
	if p.ExpiresAt.After(maxExp) {
		p.ExpiresAt = maxExp
	}

	normCountries := make([]string, 0, len(p.AllowedCountries))
	for _, raw := range p.AllowedCountries {
		code := strings.ToUpper(strings.TrimSpace(raw))
		if len(code) != 2 {
			continue
		}
		if _, dup := g.countries[code]; !dup {
			g.countries[code] = struct{}{}
			normCountries = append(normCountries, code)
		}
	}
	normASNs := make([]uint32, 0, len(p.AllowedASNs))
	for _, asn := range p.AllowedASNs {
		if asn == 0 {
			continue
		}
		if _, dup := g.asns[asn]; !dup {
			g.asns[asn] = struct{}{}
			normASNs = append(normASNs, asn)
		}
	}
	if len(normCountries) == 0 && len(normASNs) == 0 {
		g.policy = GeoShieldPolicy{}
		return
	}

	p.AllowedCountries = normCountries
	p.AllowedASNs = normASNs
	g.policy = p
}

// Disable immediately deactivates the GeoShield policy.
func (g *GeoShield) Disable() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.policy = GeoShieldPolicy{}
	clear(g.countries)
	clear(g.asns)
	g.mu.Unlock()
}

// Snapshot returns the current GeoShield policy, auto-expiring fail-open after ExpiresAt.
func (g *GeoShield) Snapshot(now time.Time) GeoShieldPolicy {
	if g == nil {
		return GeoShieldPolicy{}
	}
	g.mu.RLock()
	p := g.policy
	g.mu.RUnlock()
	if !p.Active || !p.ExpiresAt.After(now) {
		return GeoShieldPolicy{}
	}
	return p
}

// ShouldBlock reports whether ip (with optional GeoIP country & ASN) should be
// blocked under the active GeoShield policy. Local/private IPs, protected active
// players, and IPs matching AllowedCountries or AllowedASNs are NEVER blocked.
func (g *GeoShield) ShouldBlock(ip netip.Addr, country string, asn uint32, now time.Time, isProtectedPlayer bool) (blocked bool, remaining time.Duration) {
	if g == nil || !ip.IsValid() || isProtectedPlayer {
		return false, 0
	}
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false, 0
	}

	g.mu.RLock()
	defer g.mu.RUnlock()

	if !g.policy.Active || !g.policy.ExpiresAt.After(now) {
		return false, 0
	}
	code := strings.ToUpper(strings.TrimSpace(country))
	if code != "" {
		if _, ok := g.countries[code]; ok {
			return false, 0
		}
	}
	if asn > 0 {
		if _, ok := g.asns[asn]; ok {
			return false, 0
		}
	}
	return true, g.policy.ExpiresAt.Sub(now)
}
