package notify

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
)

// BanNotice represents one individual ban action queued for aggregation.
type BanNotice struct {
	Target   string
	Port     uint16
	Category string
	Reason   string
	TTL      time.Duration
	At       time.Time
}

type dedupeEntry struct {
	lastSent   time.Time
	suppressed int
}

// Aggregator deduplicates noisy alerts and collapses bursts of individual bans
// into a single summarized EventBanSummary notification.
type Aggregator struct {
	mu           sync.Mutex
	meta         HostMeta
	batchWindow  time.Duration
	batchMax     int
	dedupeWindow time.Duration
	dedupe       lru.Store[string, dedupeEntry]

	banStartedAt time.Time
	banCount     int
	banSamples   []string
	banReasons   map[string]int
}

// NewAggregator constructs an Aggregator with defaults from internal/defaults.
func NewAggregator(meta HostMeta, batchWindow, dedupeWindow time.Duration, batchMax int) *Aggregator {
	if batchWindow <= 0 {
		batchWindow = defaults.NotifyBanBatchWindow
	}
	if dedupeWindow <= 0 {
		dedupeWindow = defaults.NotifyDedupeWindow
	}
	if batchMax <= 0 {
		batchMax = defaults.NotifyBanBatchMaxItems
	}
	cache, _ := lru.New[string, dedupeEntry](defaults.NotifyQueueCapacity, nil) //nolint:errcheck // Constant > 0.
	return &Aggregator{
		meta:         meta,
		batchWindow:  batchWindow,
		batchMax:     batchMax,
		dedupeWindow: dedupeWindow,
		dedupe:       cache,
		banReasons:   make(map[string]int),
	}
}

// AllowEvent enforces deduplication for events that specify a non-empty DedupeKey.
// Critical lifecycle transitions (open/closed) bypass suppression.
func (a *Aggregator) AllowEvent(ev Event, now time.Time) (allowed bool, suppressedPrior int) {
	if ev.DedupeKey == "" || ev.Kind == EventIncidentOpen || ev.Kind == EventIncidentClosed {
		return true, 0
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	cur, ok := a.dedupe.Get(ev.DedupeKey)
	if ok && now.Sub(cur.lastSent) < a.dedupeWindow {
		cur.suppressed++
		a.dedupe.Put(ev.DedupeKey, cur)
		return false, cur.suppressed
	}
	prior := 0
	if ok {
		prior = cur.suppressed
	}
	a.dedupe.Put(ev.DedupeKey, dedupeEntry{lastSent: now, suppressed: 0})
	return true, prior
}

// AddBan records one ban action and returns a ready EventBanSummary immediately
// if the batch ceiling (NotifyBanBatchMaxItems) is reached.
func (a *Aggregator) AddBan(n BanNotice) (Event, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.banCount == 0 {
		a.banStartedAt = n.At.UTC()
	}
	a.banCount++
	if len(a.banSamples) < defaults.NotifyMaxBatchSampleTargets && n.Target != "" {
		a.banSamples = append(a.banSamples, n.Target)
	}
	cat := n.Category
	if cat == "" {
		cat = "automated"
	}
	a.banReasons[cat]++

	if a.banCount >= a.batchMax {
		return a.flushLocked(n.At), true
	}
	return Event{}, false
}

// FlushBans emits an aggregated EventBanSummary if any bans are pending and either
// force is true or NotifyBanBatchWindow has elapsed since the first ban in the batch.
func (a *Aggregator) FlushBans(now time.Time, force bool) (Event, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.banCount == 0 {
		return Event{}, false
	}
	if !force && now.Sub(a.banStartedAt) < a.batchWindow {
		return Event{}, false
	}
	return a.flushLocked(now), true
}

func (a *Aggregator) flushLocked(now time.Time) Event {
	count := a.banCount
	samples := append([]string(nil), a.banSamples...)
	reasons := make([]string, 0, len(a.banReasons))
	for k, v := range a.banReasons {
		reasons = append(reasons, fmt.Sprintf("%s: %d", k, v))
	}
	slices.Sort(reasons)
	window := max(now.UTC().Sub(a.banStartedAt), 0)

	a.banCount = 0
	a.banSamples = nil
	a.banReasons = make(map[string]int)

	sampleText := strings.Join(samples, ", ")
	if count > len(samples) {
		sampleText = fmt.Sprintf("%s (+%d more)", sampleText, count-len(samples))
	}

	return Event{
		ID:       fmt.Sprintf("bans:%d", now.UTC().UnixNano()),
		Channel:  ChannelWarning,
		Kind:     EventBanSummary,
		Title:    fmt.Sprintf("Aggregated Ban Summary (%d bans)", count),
		Hostname: a.meta.Hostname,
		HostIP:   a.meta.HostIP,
		Fields: []Field{
			{Name: "Host", Value: formatHost(a.meta), Inline: true},
			{Name: "Total Banned", Value: fmt.Sprintf("%d", count), Inline: true},
			{Name: "Window", Value: window.Round(time.Second).String(), Inline: true},
			{Name: "Breakdown", Value: strings.Join(reasons, ", "), Inline: false},
			{Name: "Sample Targets", Value: sampleText, Inline: false},
		},
		OccurredAt: now.UTC(),
	}
}
