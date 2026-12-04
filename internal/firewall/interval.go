package firewall

import (
	"net/netip"
	"slices"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

const bitsPerByte = 8

// addrRange represents an inclusive IP address interval [start, end].
type addrRange struct {
	start netip.Addr
	end   netip.Addr
}

// coalescePrefixes merges overlapping and adjacent prefixes of the same address
// family into sorted, strictly disjoint inclusive ranges so nftables interval
// sets never reject overlapping whitelist entries (e.g. 127.0.0.1/32 inside 127.0.0.0/8).
func coalescePrefixes(prefixes []netip.Prefix, wantV4 bool) []addrRange {
	raw := make([]addrRange, 0, len(prefixes))
	for _, p := range prefixes {
		p = netx.CanonicalPrefix(p)
		if !p.IsValid() || p.Bits() == 0 {
			continue
		}
		if p.Addr().Is4() != wantV4 {
			continue
		}
		raw = append(raw, addrRange{
			start: p.Masked().Addr(),
			end:   lastAddrInPrefix(p),
		})
	}
	if len(raw) == 0 {
		return nil
	}

	slices.SortFunc(raw, func(a, b addrRange) int {
		if c := a.start.Compare(b.start); c != 0 {
			return c
		}
		return a.end.Compare(b.end)
	})

	merged := make([]addrRange, 0, len(raw))
	cur := raw[0]
	for _, next := range raw[1:] {
		if overlapsOrAdjacent(cur.end, next.start) {
			if next.end.Compare(cur.end) > 0 {
				cur.end = next.end
			}
			continue
		}
		merged = append(merged, cur)
		cur = next
	}
	merged = append(merged, cur)
	return merged
}

func overlapsOrAdjacent(curEnd, nextStart netip.Addr) bool {
	if nextStart.Compare(curEnd) <= 0 {
		return true
	}
	nextAfterEnd := curEnd.Next()
	return nextAfterEnd.IsValid() && nextStart.Compare(nextAfterEnd) == 0
}

func lastAddrInPrefix(pfx netip.Prefix) netip.Addr {
	addr := pfx.Masked().Addr()
	bits := pfx.Bits()
	raw := addr.AsSlice()
	out := make([]byte, len(raw))
	copy(out, raw)

	totalBits := len(out) * bitsPerByte
	for bit := bits; bit < totalBits; bit++ {
		shift := uint(bitsPerByte - 1 - (bit % bitsPerByte))
		out[bit/bitsPerByte] |= 1 << shift
	}
	res, ok := netip.AddrFromSlice(out)
	if !ok {
		return addr
	}
	return res
}
