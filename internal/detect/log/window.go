package log

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
)

const dimensionSourceCapMultiplier = 4

type failWindow struct {
	windowStart time.Time
	count       int
}

type keyWindow struct {
	windowStart time.Time
	count       int
	sources     map[netip.Addr]int
}

func bumpFailWindow(store lru.Store[netip.Addr, failWindow], ip netip.Addr, window time.Duration, at time.Time) int {
	rec := store.Update(ip, func(cur failWindow, exists bool) failWindow {
		if !exists || at.Sub(cur.windowStart) > window {
			return failWindow{windowStart: at, count: 1}
		}
		cur.count++
		return cur
	})
	return rec.count
}

func bumpKeyWindow(store lru.Store[string, keyWindow], key string, ip netip.Addr, window time.Duration, at time.Time) keyWindow {
	return store.Update(key, func(cur keyWindow, exists bool) keyWindow {
		if !exists || at.Sub(cur.windowStart) > window {
			return keyWindow{
				windowStart: at,
				count:       1,
				sources:     map[netip.Addr]int{ip: 1},
			}
		}
		cur.count++
		if cur.sources == nil {
			cur.sources = make(map[netip.Addr]int)
		}
		if _, known := cur.sources[ip]; known || len(cur.sources) < defaults.MaxFindingSources*dimensionSourceCapMultiplier {
			cur.sources[ip]++
		}
		return cur
	})
}

func topOffenders(offenders map[netip.Addr]int, limit int) (sources []netip.Addr, maxCount int) {
	type pair struct {
		ip  netip.Addr
		cnt int
	}
	ranked := make([]pair, 0, len(offenders))
	for ip, cnt := range offenders {
		ranked = append(ranked, pair{ip: ip, cnt: cnt})
	}
	slices.SortFunc(ranked, func(a, b pair) int {
		if c := cmp.Compare(b.cnt, a.cnt); c != 0 {
			return c
		}
		return a.ip.Compare(b.ip)
	})
	if len(ranked) == 0 {
		return nil, 0
	}
	n := min(len(ranked), limit)
	sources = make([]netip.Addr, n)
	for i := range n {
		sources[i] = ranked[i].ip
	}
	return sources, ranked[0].cnt
}
