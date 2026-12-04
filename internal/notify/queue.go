package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/store"
)

type queuedItem struct {
	storeKey string
	event    Event
}

// DispatcherOptions configures the priority notification dispatcher.
type DispatcherOptions struct {
	Notifier   Notifier
	Store      *store.Store
	Aggregator *Aggregator
	Clock      clock.Clock
	Logger     *slog.Logger
	Capacity   int
}

// Dispatcher delivers notifications in strict priority order (Critical > Warning > Info)
// with deduplication, ban aggregation, and bbolt persistence for Critical events so
// critical alerts survive transient outages and daemon restarts.
type Dispatcher struct {
	notifier Notifier
	store    *store.Store
	agg      *Aggregator
	clk      clock.Clock
	log      *slog.Logger
	capacity int

	seq atomic.Uint64

	mu       sync.Mutex
	critical []queuedItem
	warning  []queuedItem
	info     []queuedItem
	wakeup   chan struct{}
}

// NewDispatcher constructs a priority Dispatcher. Call LoadPending at startup to
// recover any undelivered critical events from bbolt before starting Run.
func NewDispatcher(opts DispatcherOptions) *Dispatcher {
	clk := opts.Clock
	if clk == nil {
		clk = clock.NewReal()
	}
	agg := opts.Aggregator
	if agg == nil {
		agg = NewAggregator(HostMeta{}, 0, 0, 0)
	}
	capLimit := opts.Capacity
	if capLimit <= 0 {
		capLimit = defaults.NotifyQueueCapacity
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Dispatcher{
		notifier: opts.Notifier,
		store:    opts.Store,
		agg:      agg,
		clk:      clk,
		log:      logger,
		capacity: capLimit,
		wakeup:   make(chan struct{}, 1),
	}
}

// LoadPending restores persisted undelivered Critical events from store.BucketNotifyQueue.
func (d *Dispatcher) LoadPending(ctx context.Context) (int, error) {
	if d.store == nil {
		return 0, nil
	}
	var loaded []queuedItem
	err := d.store.View(ctx, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(store.BucketNotifyQueue))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var ev Event
			if unmarshalErr := json.Unmarshal(v, &ev); unmarshalErr != nil {
				d.log.WarnContext(ctx, "skipping corrupt persisted notification", "key", string(k), "error", unmarshalErr)
				return nil
			}
			loaded = append(loaded, queuedItem{storeKey: string(k), event: ev})
			return nil
		})
	})
	if err != nil {
		return 0, fmt.Errorf("load persisted notify queue: %w", err)
	}
	if len(loaded) == 0 {
		return 0, nil
	}

	d.mu.Lock()
	d.critical = append(loaded, d.critical...)
	d.mu.Unlock()
	d.signal()
	return len(loaded), nil
}

// Submit deduplicates and enqueues ev. Critical events are persisted in bbolt
// before queuing so they are never lost if the process crashes or Discord is down.
func (d *Dispatcher) Submit(ctx context.Context, ev Event) error {
	now := d.clk.Now().UTC()
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = now
	}
	if ev.Channel == 0 {
		ev.Channel = ChannelInfo
	}

	allowed, suppressed := d.agg.AllowEvent(ev, now)
	if !allowed {
		return nil
	}
	if suppressed > 0 {
		ev.Fields = append(ev.Fields, Field{
			Name:   "Suppressed Duplicates",
			Value:  fmt.Sprintf("%d prior identical alert(s)", suppressed),
			Inline: true,
		})
	}

	item := queuedItem{event: ev}
	if ev.Channel == ChannelCritical && d.store != nil {
		key := fmt.Sprintf("%020d:%s", d.seq.Add(1), ev.ID)
		if err := d.store.PutJSON(ctx, store.BucketNotifyQueue, key, ev); err != nil {
			return fmt.Errorf("persist critical alert: %w", err)
		}
		item.storeKey = key
	}

	d.enqueue(item)
	d.signal()
	return nil
}

// SubmitBan feeds an individual ban into the Aggregator and immediately enqueues
// a summarized EventBanSummary if the batch ceiling is reached.
func (d *Dispatcher) SubmitBan(ctx context.Context, notice BanNotice) error {
	if notice.At.IsZero() {
		notice.At = d.clk.Now().UTC()
	}
	if summary, ready := d.agg.AddBan(notice); ready {
		return d.Submit(ctx, summary)
	}
	return nil
}

// FlushBans forces emission of any accumulated bans into the queue.
func (d *Dispatcher) FlushBans(ctx context.Context, force bool) error {
	if summary, ready := d.agg.FlushBans(d.clk.Now().UTC(), force); ready {
		return d.Submit(ctx, summary)
	}
	return nil
}

// DeliverNext pops the highest-priority queued event and sends it via Notifier.
// Returns (delivered, err). Failed Critical items are requeued and remain persisted.
func (d *Dispatcher) DeliverNext(ctx context.Context) (bool, error) {
	item, ok := d.pop()
	if !ok {
		return false, nil
	}
	if d.notifier == nil {
		return true, nil
	}

	if err := d.notifier.Send(ctx, item.event); err != nil {
		if item.event.Channel == ChannelCritical {
			d.requeueCritical(item)
		}
		return false, err
	}

	if item.storeKey != "" && d.store != nil {
		if delErr := d.store.Delete(ctx, store.BucketNotifyQueue, item.storeKey); delErr != nil {
			d.log.WarnContext(ctx, "failed to delete delivered critical notification", "key", item.storeKey, "error", delErr)
		}
	}
	return true, nil
}

// Run delivers queued events and flushes ban batches until ctx is cancelled,
// then performs a best-effort flush of remaining bans.
func (d *Dispatcher) Run(ctx context.Context) error {
	ticker := time.NewTicker(defaults.NotifyDrainInterval)
	defer ticker.Stop()

	for {
		delivered, err := d.DeliverNext(ctx)
		if err != nil {
			d.log.WarnContext(ctx, "notification delivery failed", "error", err)
		} else if delivered {
			continue
		}

		select {
		case <-ctx.Done():
			return nil
		case <-d.wakeup:
		case <-ticker.C:
			if flushErr := d.FlushBans(ctx, false); flushErr != nil {
				d.log.WarnContext(ctx, "failed to flush ban summary", "error", flushErr)
			}
		}
	}
}

// PendingCount returns the total number of queued events across all priority lanes.
func (d *Dispatcher) PendingCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.critical) + len(d.warning) + len(d.info)
}

func (d *Dispatcher) enqueue(item queuedItem) {
	d.mu.Lock()
	defer d.mu.Unlock()

	switch item.event.Channel {
	case ChannelCritical:
		if len(d.critical) < defaults.NotifyMaxPersistedCritical {
			d.critical = append(d.critical, item)
		}
	case ChannelWarning:
		if len(d.warning) >= d.capacity {
			d.warning = d.warning[1:]
		}
		d.warning = append(d.warning, item)
	default:
		if len(d.info) >= d.capacity {
			d.info = d.info[1:]
		}
		d.info = append(d.info, item)
	}
}

func (d *Dispatcher) requeueCritical(item queuedItem) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.critical) < defaults.NotifyMaxPersistedCritical {
		d.critical = append([]queuedItem{item}, d.critical...)
	}
}

func (d *Dispatcher) pop() (queuedItem, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if len(d.critical) > 0 {
		it := d.critical[0]
		d.critical = d.critical[1:]
		return it, true
	}
	if len(d.warning) > 0 {
		it := d.warning[0]
		d.warning = d.warning[1:]
		return it, true
	}
	if len(d.info) > 0 {
		it := d.info[0]
		d.info = d.info[1:]
		return it, true
	}
	return queuedItem{}, false
}

func (d *Dispatcher) signal() {
	select {
	case d.wakeup <- struct{}{}:
	default:
	}
}
