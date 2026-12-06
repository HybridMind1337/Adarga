package learn

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/store"
)

const (
	// MetaKeyAutoTune is the bbolt meta key persisting self-healing FP scale factors.
	MetaKeyAutoTune = "learn_fp_autotune"

	maxWarmupPorts   = 512
	maxAutoTuneKeys  = 512
	autoTuneMaxSteps = 4
)

// PortWarmupTracker places newly discovered ports into a temporary per-port
// shadow-learning period so newly launched game servers or Docker containers
// learn clean baselines without false positives while existing ports stay active.
type PortWarmupTracker struct {
	mu       sync.RWMutex
	duration time.Duration
	until    map[uint16]time.Time
}

// NewPortWarmupTracker constructs a per-port shadow warm-up tracker.
func NewPortWarmupTracker(duration time.Duration) *PortWarmupTracker {
	if duration <= 0 {
		duration = defaults.PortWarmupDuration
	}
	return &PortWarmupTracker{
		duration: duration,
		until:    make(map[uint16]time.Time),
	}
}

// MarkNewPorts registers newly discovered ports for shadow warm-up until now+duration.
func (w *PortWarmupTracker) MarkNewPorts(ports []uint16, now time.Time) {
	if w == nil || len(ports) == 0 {
		return
	}
	deadline := now.UTC().Add(w.duration)
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, p := range ports {
		if p == 0 {
			continue
		}
		if _, exists := w.until[p]; !exists && len(w.until) >= maxWarmupPorts {
			continue
		}
		w.until[p] = deadline
	}
}

// IsWarmingUp reports whether port is currently in its per-port shadow-learning window.
func (w *PortWarmupTracker) IsWarmingUp(port uint16, now time.Time) bool {
	if w == nil || port == 0 {
		return false
	}
	w.mu.RLock()
	exp, ok := w.until[port]
	w.mu.RUnlock()
	return ok && exp.After(now)
}

// ActivePorts returns a sorted slice of ports currently warming up, pruning expired ones.
func (w *PortWarmupTracker) ActivePorts(now time.Time) []uint16 {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	var out []uint16
	for p, exp := range w.until {
		if exp.After(now) {
			out = append(out, p)
		} else {
			delete(w.until, p)
		}
	}
	slices.Sort(out)
	return out
}

type outboundPeerRecord struct {
	packets  uint64
	lastSeen time.Time
}

// OutboundPeerTrust learns external peer IPs that this host initiates clean
// outbound connections toward (e.g. Steam Master, FastDL, DNS, APIs, MySQL)
// inside a bounded LRU so legitimate replies are never mistaken for UDP floods.
type OutboundPeerTrust struct {
	mu    sync.Mutex
	ttl   time.Duration
	store lru.Store[netip.Addr, outboundPeerRecord]
}

// NewOutboundPeerTrust constructs a bounded-LRU outbound peer trust tracker.
func NewOutboundPeerTrust(ttl time.Duration) *OutboundPeerTrust {
	if ttl <= 0 {
		ttl = defaults.OutboundPeerTrustTTL
	}
	st, _ := lru.New[netip.Addr, outboundPeerRecord](defaults.MaxReputationEntries, nil) //nolint:errcheck // Constant > 0.
	return &OutboundPeerTrust{ttl: ttl, store: st}
}

// ObserveCleanEgress records clean outbound packets sent by this VPS to dstIP.
// Calls exceeding OutboundPeerMaxCleanPPS are ignored so outbound flood victims
// are never auto-trusted.
func (o *OutboundPeerTrust) ObserveCleanEgress(dstIP netip.Addr, packets uint64, now time.Time) {
	if o == nil || packets == 0 || packets > defaults.OutboundPeerMaxCleanPPS {
		return
	}
	ip := netx.NormalizeAddr(dstIP)
	if !ip.IsValid() || ip.IsLoopback() || ip.IsMulticast() {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.store.Update(ip, func(cur outboundPeerRecord, exists bool) outboundPeerRecord {
		if !exists || now.Sub(cur.lastSeen) > o.ttl {
			return outboundPeerRecord{packets: packets, lastSeen: now}
		}
		return outboundPeerRecord{packets: cur.packets + packets, lastSeen: now}
	})
}

// Revoke removes ip immediately from outbound peer trust (e.g. if ip begins flooding).
func (o *OutboundPeerTrust) Revoke(ip netip.Addr) {
	if o == nil {
		return
	}
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() {
		return
	}
	o.mu.Lock()
	o.store.Delete(ip)
	o.mu.Unlock()
}

// IsTrusted reports whether ip is a recently contacted clean outbound peer.
func (o *OutboundPeerTrust) IsTrusted(ip netip.Addr, now time.Time) bool {
	if o == nil {
		return false
	}
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	rec, ok := o.store.Get(ip)
	if !ok || now.Sub(rec.lastSeen) > o.ttl {
		return false
	}
	return rec.packets >= defaults.OutboundPeerMinPackets
}

// ActiveCount returns how many external peers are currently trusted.
func (o *OutboundPeerTrust) ActiveCount(now time.Time) int {
	if o == nil {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	count := 0
	o.store.Range(func(_ netip.Addr, rec outboundPeerRecord) bool {
		if now.Sub(rec.lastSeen) <= o.ttl && rec.packets >= defaults.OutboundPeerMinPackets {
			count++
		}
		return true
	})
	return count
}

// AutoTuneEntry records bounded false-positive threshold relaxation for one
// (serviceID, detector) pair triggered by operator unbans.
type AutoTuneEntry struct {
	ServiceID string    `json:"service_id"`
	Detector  string    `json:"detector"`
	Steps     int       `json:"steps"`
	Scale     float64   `json:"scale"`
	UpdatedAt time.Time `json:"updated_at"`
}

// FeedbackAutoTuner implements Adarga's self-healing false-positive feedback loop:
// when an operator manually unbans an automatically banned IP, only that specific
// (serviceID, detector) threshold relaxes gradually (capped at AutoTuneMaxScale),
// never weakening protection on any other port or detector.
type FeedbackAutoTuner struct {
	st *store.Store

	mu      sync.RWMutex
	entries map[string]AutoTuneEntry
}

// NewFeedbackAutoTuner constructs a FeedbackAutoTuner and restores persisted entries.
func NewFeedbackAutoTuner(ctx context.Context, st *store.Store) *FeedbackAutoTuner {
	f := &FeedbackAutoTuner{
		st:      st,
		entries: make(map[string]AutoTuneEntry),
	}
	if st != nil {
		var saved []AutoTuneEntry
		if err := st.GetJSON(ctx, store.BucketMeta, MetaKeyAutoTune, &saved); err == nil {
			for _, e := range saved {
				if e.ServiceID != "" && e.Detector != "" && e.Scale > 1.0 {
					f.entries[autoTuneKey(e.ServiceID, e.Detector)] = e
				}
			}
		}
	}
	return f
}

// RecordFalsePositive records one operator-confirmed false-positive correction for
// (serviceID, detector), gently raising its threshold scale up to AutoTuneMaxScale.
func (f *FeedbackAutoTuner) RecordFalsePositive(ctx context.Context, serviceID, detector string, now time.Time) float64 {
	if f == nil {
		return 1.0
	}
	svc := strings.TrimSpace(serviceID)
	det := strings.TrimSpace(detector)
	if svc == "" || det == "" {
		return 1.0
	}

	key := autoTuneKey(svc, det)
	f.mu.Lock()
	cur, exists := f.entries[key]
	if !exists && len(f.entries) >= maxAutoTuneKeys {
		f.mu.Unlock()
		return 1.0
	}
	nextSteps := min(cur.Steps+1, autoTuneMaxSteps)
	scale := min(1.0+float64(nextSteps)*defaults.AutoTuneStepScale, defaults.AutoTuneMaxScale)
	f.entries[key] = AutoTuneEntry{
		ServiceID: svc,
		Detector:  det,
		Steps:     nextSteps,
		Scale:     scale,
		UpdatedAt: now.UTC(),
	}
	snapshot := f.snapshotLocked()
	f.mu.Unlock()

	if f.st != nil {
		if err := f.st.PutJSON(ctx, store.BucketMeta, MetaKeyAutoTune, snapshot); err != nil {
			// Best-effort persistence: in-memory auto-tune remains active even if disk write fails.
			return scale
		}
	}
	return scale
}

// Scale returns the active self-healed threshold multiplier (>= 1.0) for (serviceID, detector).
func (f *FeedbackAutoTuner) Scale(serviceID, detector string) float64 {
	if f == nil {
		return 1.0
	}
	f.mu.RLock()
	e, ok := f.entries[autoTuneKey(serviceID, detector)]
	f.mu.RUnlock()
	if !ok || e.Scale < 1.0 {
		return 1.0
	}
	return e.Scale
}

// AdjustmentCount returns the total number of false-positive self-healing adjustments applied.
func (f *FeedbackAutoTuner) AdjustmentCount() int {
	if f == nil {
		return 0
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	total := 0
	for _, e := range f.entries {
		total += e.Steps
	}
	return total
}

func (f *FeedbackAutoTuner) snapshotLocked() []AutoTuneEntry {
	out := make([]AutoTuneEntry, 0, len(f.entries))
	for _, e := range f.entries {
		out = append(out, e)
	}
	return out
}

func autoTuneKey(serviceID, detector string) string {
	return fmt.Sprintf("%s|%s", strings.TrimSpace(serviceID), strings.TrimSpace(detector))
}
