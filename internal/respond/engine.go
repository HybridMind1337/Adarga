package respond

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/incident"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
	"github.com/hybridmind1337/adarga/internal/kit/ratelimit"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

const (
	secondsPerMinute     = 60.0
	defaultShieldRatePPS = 100
	defaultShieldBurst   = 200
)

type offenseHistory struct {
	count    uint32
	lastSeen time.Time
}

// Options configures the response Coordinator Engine.
type Options struct {
	Guard     *firewall.Guard
	Whitelist *whitelist.List
	Store     *store.Store
	Clock     clock.Clock
	Logger    *slog.Logger
	Alerts    AlertSink
	BanPerMin int
	BanBurst  int
}

// Engine implements Coordinator with bounded LRU repeat-offender tracking,
// ban-rate circuit breaker, persistent panic/resume flag, incident lifecycle
// management, and bbolt persistence.
type Engine struct {
	guard     *firewall.Guard
	wl        *whitelist.List
	st        *store.Store
	clk       clock.Clock
	logger    *slog.Logger
	alerts    AlertSink
	banBudget *ratelimit.Limiter
	offenses  lru.Store[netip.Prefix, offenseHistory]
	players   *PlayerShield

	disabled               atomic.Bool
	disableSubnetExpansion atomic.Bool
	mu                     sync.Mutex
	hooks                  SelfLearningHooks
	incidents              map[string]*incident.Incident
	seq                    atomic.Uint64
}

// NewEngine constructs a Coordinator Engine with injected dependencies.
func NewEngine(opts Options) (*Engine, error) {
	clk := opts.Clock
	if clk == nil {
		clk = clock.NewReal()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	banPerMin := opts.BanPerMin
	if banPerMin <= 0 {
		banPerMin = defaults.BanRateLimitPerMinute
	}
	banBurst := opts.BanBurst
	if banBurst <= 0 {
		banBurst = defaults.BanRateBurst
	}

	budget, err := ratelimit.New(float64(banPerMin)/secondsPerMinute, banBurst)
	if err != nil {
		return nil, fmt.Errorf("create ban circuit breaker: %w", err)
	}
	offenses, err := lru.New[netip.Prefix, offenseHistory](defaults.MaxReputationEntries, nil)
	if err != nil {
		return nil, fmt.Errorf("create offense LRU: %w", err)
	}

	return &Engine{
		guard:     opts.Guard,
		wl:        opts.Whitelist,
		st:        opts.Store,
		clk:       clk,
		logger:    logger,
		alerts:    opts.Alerts,
		banBudget: budget,
		offenses:  offenses,
		players:   NewPlayerShield(),
		incidents: make(map[string]*incident.Incident),
	}, nil
}

// IsDisabled reports whether mitigation is persistently disabled after `adarga panic`.
func (e *Engine) IsDisabled() bool { return e.disabled.Load() }

// SetDisableSubnetExpansion disables automatic IPv4 /32 -> /24 consolidation
// (recommended on game server hosts to prevent collateral bans across CGNAT ISPs).
func (e *Engine) SetDisableSubnetExpansion(v bool) { e.disableSubnetExpansion.Store(v) }

// SubnetExpansionDisabled reports whether automatic /24 subnet expansion is disabled.
func (e *Engine) SubnetExpansionDisabled() bool { return e.disableSubnetExpansion.Load() }

// ObserveActivePlayer records clean normal-rate gameplay for ip in the Active Player Shield.
func (e *Engine) ObserveActivePlayer(ip netip.Addr, now time.Time, instant bool) {
	e.players.ObserveClean(ip, now, instant)
}

// RevokeActivePlayer immediately revokes player shield immunity for an offending IP.
func (e *Engine) RevokeActivePlayer(ip netip.Addr) {
	e.players.Revoke(ip)
}

// ActiveProtectedPlayers returns the number of currently tracked active game players.
func (e *Engine) ActiveProtectedPlayers() int {
	return e.players.ActiveCount()
}

// IsActivePlayer reports whether ip is currently protected by the Active Player Shield.
func (e *Engine) IsActivePlayer(ip netip.Addr, now time.Time) bool {
	return e.players.IsProtected(ip, now)
}

// SetSelfLearningHooks attaches autonomous self-learning safety callbacks to Engine.
func (e *Engine) SetSelfLearningHooks(h SelfLearningHooks) {
	e.mu.Lock()
	e.hooks = h
	e.mu.Unlock()
}

func (e *Engine) selfLearningHooks() SelfLearningHooks {
	e.mu.Lock()
	h := e.hooks
	e.mu.Unlock()
	return h
}

// Handle evaluates findings against the 0..5 escalation ladder and executes
// guarded mitigations while persisting full explainability decisions.
// When disabled after panic, findings are ignored without modifying firewall state.
func (e *Engine) Handle(ctx context.Context, findings []detect.Finding) ([]Decision, error) {
	if e.disabled.Load() {
		return nil, nil
	}

	decisions := make([]Decision, 0, len(findings))
	for i := range findings {
		d, err := e.handleFinding(ctx, findings[i])
		if err != nil {
			return decisions, err
		}
		decisions = append(decisions, d...)
	}
	return decisions, nil
}

// ManualBan installs a guarded, time-bounded operator ban (enforcing IPv6 /64 minimum)
// and records it in the store.
func (e *Engine) ManualBan(ctx context.Context, prefix netip.Prefix, dir protocol.Direction, ttl time.Duration, reason string) error {
	if e.disabled.Load() {
		return ErrProtectionDisabled
	}

	pfx := NormalizeBanPrefix(prefix)
	now := e.clk.Now().UTC()
	if reason == "" {
		reason = "manual operator ban"
	}

	rule := firewall.Rule{
		ID:        e.nextID("ban"),
		Action:    firewall.ActionDrop,
		Direction: dir,
		Prefix:    pfx,
		TTL:       ttl,
		Reason:    reason,
		CreatedAt: now,
	}

	if err := e.guard.Apply(ctx, rule); err != nil {
		return err
	}

	rec := BanRecord{Rule: rule, ExpiresAt: rule.ExpiresAt()}
	if err := e.persistBan(ctx, rec); err != nil {
		return err
	}

	return e.persistDecision(ctx, Decision{
		ID:        e.nextID("dec"),
		Level:     LevelTempBan,
		Detector:  "operator",
		Evidence:  detect.Evidence{Summary: reason, Confidence: 1.0},
		Actions:   []ActionKind{ActionManualBan},
		Target:    pfx.String(),
		ExpiresAt: rec.ExpiresAt,
		Timestamp: now,
	})
}

// ManualUnban removes any active owned ban matching prefix from both kernel and store.
func (e *Engine) ManualUnban(ctx context.Context, prefix netip.Prefix) error {
	pfx := NormalizeBanPrefix(prefix)
	bans, err := e.ListBans(ctx)
	if err != nil {
		return err
	}

	hooks := e.selfLearningHooks()
	for i := range bans {
		b := &bans[i]
		if b.Rule.Prefix != pfx {
			continue
		}
		if rmErr := e.guard.Remove(ctx, b.Rule.ID); rmErr != nil {
			return rmErr
		}
		if e.st != nil {
			if delErr := e.st.Delete(ctx, store.BucketBans, b.Rule.ID); delErr != nil {
				return delErr
			}
		}
		if hooks.OnFalsePositive != nil && b.ServiceID != "" && b.Detector != "" {
			hooks.OnFalsePositive(ctx, b.ServiceID, b.Detector)
		}
	}

	return e.persistDecision(ctx, Decision{
		ID:        e.nextID("dec"),
		Level:     LevelObserve,
		Detector:  "operator",
		Evidence:  detect.Evidence{Summary: "manual operator unban", Confidence: 1.0},
		Actions:   []ActionKind{ActionManualUnban},
		Target:    pfx.String(),
		Timestamp: e.clk.Now().UTC(),
	})
}

// ListBans returns all unexpired Adarga-owned ban records from persistent storage
// (or from the firewall guard when running without a store).
func (e *Engine) ListBans(ctx context.Context) ([]BanRecord, error) {
	now := e.clk.Now().UTC()
	if e.st == nil {
		return e.listBansFromGuard(ctx, now)
	}

	var active []BanRecord
	var expiredIDs []string
	err := e.st.View(ctx, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(store.BucketBans))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var rec BanRecord
			if uErr := json.Unmarshal(v, &rec); uErr != nil {
				return fmt.Errorf("unmarshal ban %q: %w", string(k), uErr)
			}
			if rec.ExpiresAt.After(now) {
				active = append(active, rec)
			} else {
				expiredIDs = append(expiredIDs, string(k))
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}

	for _, id := range expiredIDs {
		_ = e.st.Delete(ctx, store.BucketBans, id) //nolint:errcheck // Lazy expiry cleanup.
	}
	return active, nil
}

// ReconcileStartup checks persistent panic/disabled state first; if disabled,
// ensures Adarga-owned rules stay flushed and does NOT restore bans until
// explicit `adarga resume`. Otherwise reconciles unexpired persisted bans into
// the kernel and emits a warning if starting in ObserveOnly (no admin entry).
func (e *Engine) ReconcileStartup(ctx context.Context) error {
	state, err := LoadProtectionState(ctx, e.st)
	if err != nil {
		return err
	}
	if state.Disabled {
		e.disabled.Store(true)
		return e.guard.FlushOwned(ctx)
	}
	e.disabled.Store(false)

	bans, err := e.ListBans(ctx)
	if err != nil {
		return err
	}

	now := e.clk.Now().UTC()
	desired := make([]firewall.Rule, 0, len(bans))
	for i := range bans {
		b := &bans[i]
		rem := b.ExpiresAt.Sub(now)
		if rem <= 0 {
			continue
		}
		r := b.Rule
		r.TTL = rem
		desired = append(desired, r)
	}

	if err := e.guard.Reconcile(ctx, desired); err != nil {
		return err
	}
	if warn := e.guard.StartupWarning(); warn != "" {
		e.emitAlert(ctx, Alert{
			Kind:      AlertObserveOnlyNoAdmin,
			Title:     "Adarga started in observe-only mode",
			Summary:   warn,
			Timestamp: now,
		})
	}
	return nil
}

// Panic immediately flushes ALL Adarga-owned firewall rules (never touching
// foreign rules), clears persisted bans, persists disabled=true across restarts,
// and notifies Discord (Safety Invariant #5).
func (e *Engine) Panic(ctx context.Context) error {
	if err := e.guard.FlushOwned(ctx); err != nil {
		return fmt.Errorf("panic flush owned firewall rules: %w", err)
	}

	now := e.clk.Now().UTC()
	e.disabled.Store(true)

	if e.st != nil {
		if err := e.clearPersistedBans(ctx); err != nil {
			return err
		}
		if err := PersistPanicDisabled(ctx, e.st, now, "emergency panic flush executed", "operator"); err != nil {
			return err
		}
	}

	e.emitAlert(ctx, Alert{
		Kind:      AlertPanicDisabled,
		Title:     "Adarga PANIC executed — protection disabled",
		Summary:   "All Adarga-owned firewall rules have been flushed and mitigation is persistently disabled across restarts until 'adarga resume' is run.",
		Timestamp: now,
	})

	return e.persistDecision(ctx, Decision{
		ID:        e.nextID("dec"),
		Level:     LevelObserve,
		Detector:  "operator",
		Evidence:  detect.Evidence{Summary: "emergency panic flush executed; protection disabled", Confidence: 1.0},
		Actions:   []ActionKind{ActionPanicFlush},
		Timestamp: now,
	})
}

// Resume re-enables Adarga protection after a panic, clears the persistent
// disabled flag, re-establishes base tables + kernel allow sets, and notifies Discord.
func (e *Engine) Resume(ctx context.Context) error {
	now := e.clk.Now().UTC()
	if e.st != nil {
		state := ProtectionState{
			Disabled:  false,
			Reason:    "operator resumed protection",
			ChangedAt: now,
			ChangedBy: "operator",
		}
		if err := e.st.PutJSON(ctx, store.BucketMeta, MetaKeyProtectionDisabled, state); err != nil {
			return fmt.Errorf("persist resumed protection state: %w", err)
		}
	}

	e.disabled.Store(false)
	if err := e.guard.EnsureBase(ctx); err != nil {
		return fmt.Errorf("re-initialize firewall on resume: %w", err)
	}

	e.emitAlert(ctx, Alert{
		Kind:      AlertProtectionResumed,
		Title:     "Adarga protection resumed",
		Summary:   "Firewall base chains and kernel whitelist allow sets have been re-enabled by operator.",
		Timestamp: now,
	})

	return e.persistDecision(ctx, Decision{
		ID:        e.nextID("dec"),
		Level:     LevelObserve,
		Detector:  "operator",
		Evidence:  detect.Evidence{Summary: "operator resumed protection", Confidence: 1.0},
		Actions:   []ActionKind{ActionResume},
		Timestamp: now,
	})
}

// CheckStaleAdminSessions inspects admin_session entries unseen longer than
// defaults.AdminSessionStaleAfter and emits a proposal alert for Discord/CLI.
func (e *Engine) CheckStaleAdminSessions(ctx context.Context) []whitelist.Entry {
	if e.wl == nil {
		return nil
	}
	now := e.clk.Now().UTC()
	stale := e.wl.StaleAdminEntries(now)
	if len(stale) == 0 {
		return nil
	}

	targets := make([]string, 0, len(stale))
	for _, entry := range stale {
		targets = append(targets, entry.Prefix.String())
	}
	e.emitAlert(ctx, Alert{
		Kind:      AlertStaleAdminSessions,
		Title:     "Stale admin whitelist entries detected",
		Summary:   "The following admin_session IPs have not been observed recently; confirm removal with 'adarga whitelist remove <ip> --confirm-admin'.",
		Targets:   targets,
		Timestamp: now,
	})
	return stale
}

// PersistPanicDisabled writes the persistent disabled=true flag into store.BucketMeta.
// Exported so offline `adarga panic` can persist the flag directly when the daemon is dead.
func PersistPanicDisabled(ctx context.Context, st *store.Store, at time.Time, reason, actor string) error {
	if st == nil {
		return nil
	}
	state := ProtectionState{
		Disabled:  true,
		Reason:    reason,
		ChangedAt: at.UTC(),
		ChangedBy: actor,
	}
	if err := st.PutJSON(ctx, store.BucketMeta, MetaKeyProtectionDisabled, state); err != nil {
		return fmt.Errorf("persist panic disabled state: %w", err)
	}
	return nil
}

// LoadProtectionState loads the persisted panic/disabled state from bbolt.
func LoadProtectionState(ctx context.Context, st *store.Store) (ProtectionState, error) {
	if st == nil {
		return ProtectionState{}, nil
	}
	var state ProtectionState
	err := st.GetJSON(ctx, store.BucketMeta, MetaKeyProtectionDisabled, &state)
	if errors.Is(err, store.ErrNotFound) {
		return ProtectionState{}, nil
	}
	if err != nil {
		return ProtectionState{}, fmt.Errorf("load protection state: %w", err)
	}
	return state, nil
}

func (e *Engine) emitAlert(ctx context.Context, alert Alert) {
	if e.alerts != nil {
		e.alerts.Notify(ctx, alert)
	}
}

func (e *Engine) listBansFromGuard(ctx context.Context, now time.Time) ([]BanRecord, error) {
	rules, err := e.guard.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]BanRecord, 0, len(rules))
	for _, r := range rules {
		if r.ExpiresAt().After(now) {
			out = append(out, BanRecord{Rule: r, ExpiresAt: r.ExpiresAt()})
		}
	}
	return out, nil
}

func (e *Engine) clearPersistedBans(ctx context.Context) error {
	if err := e.st.Update(ctx, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(store.BucketBans))
		if b == nil {
			return nil
		}
		var keys [][]byte
		if err := b.ForEach(func(k, _ []byte) error {
			cp := make([]byte, len(k))
			copy(cp, k)
			keys = append(keys, cp)
			return nil
		}); err != nil {
			return err
		}
		for _, k := range keys {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("clear persisted bans on panic: %w", err)
	}
	return nil
}
