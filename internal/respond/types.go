// Package respond implements Adarga's unified escalation ladder (levels 0..5),
// ban-rate circuit breaker, IPv6 /64 normalization, non-spoofed /24 consolidation,
// repeat-offender LRU tracking, persistent panic/resume state, explainability
// ledger, and startup firewall-to-store reconciliation.
package respond

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

// MetaKeyProtectionDisabled is the bbolt meta key storing ProtectionState so
// emergency panic survives daemon restarts and reboots until explicit `adarga resume`.
const MetaKeyProtectionDisabled = "protection_disabled"

// ErrProtectionDisabled is returned when mutating ban actions are requested while
// Adarga is disabled following `adarga panic`.
var ErrProtectionDisabled = errors.New("respond: protection is disabled after panic; run 'adarga resume' to re-enable")

// Level represents Adarga's common 6-stage escalation ladder across all detectors.
type Level uint8

const (
	LevelObserve      Level = 0
	LevelRateLimit    Level = 1
	LevelTempBan      Level = 2
	LevelLongBan      Level = 3
	LevelShield       Level = 4
	LevelOverCapacity Level = 5
)

// String returns the canonical escalation level name.
func (l Level) String() string {
	switch l {
	case LevelObserve:
		return "observe"
	case LevelRateLimit:
		return "rate_limit"
	case LevelTempBan:
		return "temp_ban"
	case LevelLongBan:
		return "long_ban"
	case LevelShield:
		return "shield"
	case LevelOverCapacity:
		return "over_capacity"
	default:
		return fmt.Sprintf("level(%d)", uint8(l))
	}
}

// MarshalText serializes Level as text.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// ActionKind identifies a concrete mitigation action recorded in Decision.
type ActionKind uint8

const (
	ActionObserve ActionKind = iota + 1
	ActionRateLimit
	ActionTempBan
	ActionLongBan
	ActionShieldMode
	ActionSynProxy
	ActionXDPFilter
	ActionOverCapacityAlert
	ActionManualBan
	ActionManualUnban
	ActionPanicFlush
	ActionResume
)

// String returns the canonical action label.
func (a ActionKind) String() string {
	switch a {
	case ActionObserve:
		return "observe"
	case ActionRateLimit:
		return "rate_limit"
	case ActionTempBan:
		return "temp_ban"
	case ActionLongBan:
		return "long_ban"
	case ActionShieldMode:
		return "shield_mode"
	case ActionSynProxy:
		return "synproxy"
	case ActionXDPFilter:
		return "xdp_filter"
	case ActionOverCapacityAlert:
		return "over_capacity_alert"
	case ActionManualBan:
		return "manual_ban"
	case ActionManualUnban:
		return "manual_unban"
	case ActionPanicFlush:
		return "panic_flush"
	case ActionResume:
		return "resume"
	default:
		return fmt.Sprintf("action(%d)", uint8(a))
	}
}

// MarshalText serializes ActionKind as text.
func (a ActionKind) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

// AlertKind identifies operator-facing notifications emitted by the response engine
// (wired directly to Discord in Phase 8).
type AlertKind uint8

const (
	AlertPanicDisabled AlertKind = iota + 1
	AlertProtectionResumed
	AlertObserveOnlyNoAdmin
	AlertStaleAdminSessions
)

// Alert carries a structured operational event for Discord / notification sinks.
type Alert struct {
	Kind      AlertKind `json:"kind"`
	Title     string    `json:"title"`
	Summary   string    `json:"summary"`
	Targets   []string  `json:"targets,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// AlertSink receives operational alerts (e.g. panic, resume, observe-only fallback,
// stale admin session proposals) so Discord alerting plugs in cleanly without circular deps.
type AlertSink interface {
	Notify(ctx context.Context, alert Alert)
}

// ProtectionState persists whether active mitigation is disabled following `adarga panic`.
type ProtectionState struct {
	Disabled  bool      `json:"disabled"`
	Reason    string    `json:"reason,omitempty"`
	ChangedAt time.Time `json:"changed_at"`
	ChangedBy string    `json:"changed_by,omitempty"`
}

// Decision is the immutable audit record explaining WHY Adarga acted (Safety Invariant #6).
type Decision struct {
	ID         string          `json:"id"`
	IncidentID string          `json:"incident_id,omitempty"`
	Level      Level           `json:"level"`
	Detector   string          `json:"detector"`
	Evidence   detect.Evidence `json:"evidence"`
	Actions    []ActionKind    `json:"actions"`
	Target     string          `json:"target,omitempty"`
	ExpiresAt  time.Time       `json:"expires_at,omitzero"`
	Timestamp  time.Time       `json:"timestamp"`
}

// BanRecord persists an active firewall rule for startup reconciliation and CLI listing.
type BanRecord struct {
	Rule      firewall.Rule `json:"rule"`
	ServiceID string        `json:"service_id,omitempty"`
	Detector  string        `json:"detector,omitempty"`
	ExpiresAt time.Time     `json:"expires_at"`
}

// SelfLearningHooks connects Adarga's autonomous self-learning safety modules
// (per-port shadow warm-up, persistent handshake reputation, outbound-initiated
// peer auto-trust, and operator-unban false-positive auto-tuning) into Engine.
type SelfLearningHooks struct {
	PortWarmupCheck     func(port uint16) bool
	TrustedRegularCheck func(ip netip.Addr) bool
	OutboundPeerCheck   func(ip netip.Addr) bool
	AutoTuneScale       func(serviceID, detector string) float64
	OnFalsePositive     func(ctx context.Context, serviceID, detector string)
}

// Coordinator evaluates findings, manages manual bans, reconciles startup state,
// and executes emergency panic/resume transitions.
type Coordinator interface {
	Handle(ctx context.Context, findings []detect.Finding) ([]Decision, error)
	ManualBan(ctx context.Context, prefix netip.Prefix, dir protocol.Direction, ttl time.Duration, reason string) error
	ManualUnban(ctx context.Context, prefix netip.Prefix) error
	ListBans(ctx context.Context) ([]BanRecord, error)
	ReconcileStartup(ctx context.Context) error
	Panic(ctx context.Context) error
	Resume(ctx context.Context) error
	IsDisabled() bool
}
