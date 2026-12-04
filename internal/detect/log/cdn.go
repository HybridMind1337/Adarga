// Package log implements application-layer log detectors (SSH brute force,
// web login brute force, L7 HTTP flood) with strict trusted-CDN real-IP
// resolution and rotation-safe file tailing.
package log

import (
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/gaissmai/bart"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

// DefaultCloudflareCIDRs contains Cloudflare's published edge ranges used as
// initial fallback until refreshed dynamically from Cloudflare's official lists.
// Reference: https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
var defaultCloudflareCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

// TrustedCDN resolves real client IPs from forwarded headers ONLY when the direct
// peer IP belongs to an official CDN range or explicitly trusted reverse proxy.
type TrustedCDN struct {
	mu    sync.RWMutex
	table *bart.Table[struct{}]
}

// NewTrustedCDN constructs a TrustedCDN seeded with Cloudflare's official IP
// ranges plus any additional operator-supplied reverse-proxy CIDRs.
func NewTrustedCDN(extra ...netip.Prefix) *TrustedCDN {
	t := new(bart.Table[struct{}])
	for _, raw := range defaultCloudflareCIDRs {
		t.Insert(netip.MustParsePrefix(raw), struct{}{})
	}
	for _, p := range extra {
		p = netx.CanonicalPrefix(p)
		if p.IsValid() && p.Bits() > 0 {
			t.Insert(p, struct{}{})
		}
	}
	return &TrustedCDN{table: t}
}

// Replace atomically replaces all trusted CDN/proxy CIDRs (e.g. after live refresh).
func (c *TrustedCDN) Replace(prefixes []netip.Prefix) {
	next := new(bart.Table[struct{}])
	for _, p := range prefixes {
		p = netx.CanonicalPrefix(p)
		if p.IsValid() && p.Bits() > 0 {
			next.Insert(p, struct{}{})
		}
	}
	c.mu.Lock()
	c.table = next
	c.mu.Unlock()
}

// IsTrusted reports whether addr belongs to a trusted CDN/proxy CIDR.
func (c *TrustedCDN) IsTrusted(addr netip.Addr) bool {
	if c == nil {
		return false
	}
	addr = netx.NormalizeAddr(addr)
	if !addr.IsValid() {
		return false
	}
	c.mu.RLock()
	_, ok := c.table.Lookup(addr)
	c.mu.RUnlock()
	return ok
}

// ResolveClientIP returns the authentic client IP for an HTTP request.
// Forwarded headers (X-Forwarded-For / CF-Connecting-IP) are IGNORED unless
// peerIP is inside a trusted CDN range, preventing trivial header spoofing.
func (c *TrustedCDN) ResolveClientIP(peerIP netip.Addr, forwardedHeader string) netip.Addr {
	peerIP = netx.NormalizeAddr(peerIP)
	if !peerIP.IsValid() || !c.IsTrusted(peerIP) {
		return peerIP
	}

	hdr := strings.TrimSpace(forwardedHeader)
	if hdr == "" || hdr == "-" {
		return peerIP
	}

	// Walk right-to-left skipping trusted CDN/proxy hops to find the true client IP.
	parts := strings.Split(hdr, ",")
	for _, raw := range slices.Backward(parts) {
		cand, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		cand = netx.NormalizeAddr(cand)
		if !c.IsTrusted(cand) {
			return cand
		}
	}
	return peerIP
}
