// Package netx provides shared net/netip normalization, CIDR parsing, and
// bogon/private address classification helpers without duplicating IP logic.
package netx

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/hybridmind1337/adarga/internal/defaults"
)

// ErrInvalidAddress is returned when an IP address or CIDR string cannot be parsed.
var ErrInvalidAddress = errors.New("netx: invalid ip address or prefix")

// NormalizeAddr strips IPv4-in-IPv6 mapping (e.g. ::ffff:192.0.2.1 -> 192.0.2.1)
// and drops IPv6 zone identifiers so keys compare consistently across maps.
func NormalizeAddr(addr netip.Addr) netip.Addr {
	if !addr.IsValid() {
		return addr
	}

	return addr.Unmap().WithZone("")
}

// ParseAddr parses and normalizes an IPv4 or IPv6 address string.
func ParseAddr(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w %q: %w", ErrInvalidAddress, raw, err)
	}

	return NormalizeAddr(addr), nil
}

// ParsePrefixOrAddr parses either a CIDR prefix ("198.51.100.0/24") or a bare IP
// address ("198.51.100.5" -> "198.51.100.5/32") and returns its canonical masked prefix.
func ParsePrefixOrAddr(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w %q: %w", ErrInvalidAddress, raw, err)
		}
		return CanonicalPrefix(pfx), nil
	}

	addr, err := ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}

	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// CanonicalPrefix normalizes the prefix address and masks host bits.
func CanonicalPrefix(pfx netip.Prefix) netip.Prefix {
	if !pfx.IsValid() {
		return pfx
	}

	addr := pfx.Addr()
	bits := pfx.Bits()
	if addr.Is4In6() {
		addr = addr.Unmap()
		const v4In6PrefixBits = 96
		bits = max(bits-v4In6PrefixBits, 0)
	}

	return netip.PrefixFrom(addr.WithZone(""), bits).Masked()
}

// IsLoopbackOrPrivate reports whether addr is loopback, RFC 1918/4193 private,
// link-local, or unspecified.
func IsLoopbackOrPrivate(addr netip.Addr) bool {
	a := NormalizeAddr(addr)
	if !a.IsValid() {
		return false
	}

	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified()
}

// ParseCIDRList parses a slice of CIDR strings (ignoring empty lines and '#'
// comments) into canonical prefixes.
func ParseCIDRList(lines []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(lines))
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		pfx, err := ParsePrefixOrAddr(line)
		if err != nil {
			return nil, err
		}
		out = append(out, pfx)
	}

	return out, nil
}

// BogonPrefixes parses and returns the canonical standard IANA bogon CIDR blocks
// defined in internal/defaults.
func BogonPrefixes() ([]netip.Prefix, error) {
	return ParseCIDRList(defaults.BogonPrefixes())
}
