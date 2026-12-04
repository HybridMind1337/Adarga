// Package incident defines the shared Incident model and validated lifecycle
// state machine (open -> active -> mitigated -> closed) with bounded,
// deduplicated timelines used by respond, notify, forensics, and API.
package incident

import (
	"errors"
	"fmt"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

// ErrInvalidTransition is returned when an illegal incident state transition is attempted.
var ErrInvalidTransition = errors.New("incident: invalid state transition")

// State represents the lifecycle stage of a security incident.
type State uint8

const (
	StateOpen State = iota + 1
	StateActive
	StateMitigated
	StateClosed
)

// String returns the canonical state label.
func (s State) String() string {
	switch s {
	case StateOpen:
		return "open"
	case StateActive:
		return "active"
	case StateMitigated:
		return "mitigated"
	case StateClosed:
		return "closed"
	default:
		return fmt.Sprintf("state(%d)", uint8(s))
	}
}

// MarshalText serializes State as text.
func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText decodes State from text.
func (s *State) UnmarshalText(text []byte) error {
	switch string(text) {
	case "open":
		*s = StateOpen
	case "active":
		*s = StateActive
	case "mitigated":
		*s = StateMitigated
	case "closed":
		*s = StateClosed
	default:
		return fmt.Errorf("unknown incident state %q", string(text))
	}
	return nil
}

// TimelineEntry records a timestamped milestone or compressed repeated update.
type TimelineEntry struct {
	At      time.Time `json:"at"`
	LastAt  time.Time `json:"last_at,omitzero"`
	Count   uint32    `json:"count"`
	State   State     `json:"state"`
	Actor   string    `json:"actor"`
	Summary string    `json:"summary"`
}

// Stats tracks quantitative incident performance metrics (TTD, TTM, peak volume).
type Stats struct {
	PeakPPS        uint64        `json:"peak_pps"`
	PeakBPS        uint64        `json:"peak_bps"`
	BlockedCount   uint64        `json:"blocked_count"`
	Signatures     []string      `json:"signatures,omitempty"`
	TimeToDetect   time.Duration `json:"time_to_detect"`
	TimeToMitigate time.Duration `json:"time_to_mitigate"`
}

// Incident captures the full lifecycle and audit timeline of an attack or abuse event.
type Incident struct {
	ID         string             `json:"id"`
	State      State              `json:"state"`
	Category   detect.Category    `json:"category"`
	Severity   detect.Severity    `json:"severity"`
	ServiceID  string             `json:"service_id"`
	DstPort    uint16             `json:"dst_port"`
	Transport  protocol.Transport `json:"transport"`
	Direction  protocol.Direction `json:"direction"`
	OpenedAt   time.Time          `json:"opened_at"`
	UpdatedAt  time.Time          `json:"updated_at"`
	ClosedAt   time.Time          `json:"closed_at,omitzero"`
	Stats      Stats              `json:"stats"`
	Timeline   []TimelineEntry    `json:"timeline"`
	maxEntries int
}

// New opens a new Incident initialized in StateOpen with its opening timeline entry.
func New(id string, f detect.Finding, at time.Time, maxTimeline int) *Incident {
	if maxTimeline <= 0 {
		maxTimeline = defaults.MaxTimelineEntries
	}
	ts := at.UTC()
	inc := &Incident{
		ID:         id,
		State:      StateOpen,
		Category:   f.Category,
		Severity:   f.Severity,
		ServiceID:  f.ServiceID,
		DstPort:    f.DstPort,
		Transport:  f.Transport,
		Direction:  f.Direction,
		OpenedAt:   ts,
		UpdatedAt:  ts,
		maxEntries: maxTimeline,
	}
	inc.appendTimeline(ts, StateOpen, f.Detector, f.Evidence.Summary)
	return inc
}

// Transition validates and performs a state transition along the lifecycle:
// open -> active -> mitigated -> closed (plus open -> closed and active -> closed).
func (inc *Incident) Transition(next State, at time.Time, actor, summary string) error {
	if !allowedTransition(inc.State, next) {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, inc.State, next)
	}

	ts := at.UTC()
	inc.State = next
	inc.UpdatedAt = ts
	if next == StateMitigated && inc.Stats.TimeToMitigate == 0 && !inc.OpenedAt.IsZero() {
		inc.Stats.TimeToMitigate = max(ts.Sub(inc.OpenedAt), 0)
	}
	if next == StateClosed {
		inc.ClosedAt = ts
	}
	inc.appendTimeline(ts, next, actor, summary)
	return nil
}

// RecordUpdate appends an in-state timeline note, compressing consecutive
// identical updates and enforcing the hard MaxTimelineEntries ceiling.
func (inc *Incident) RecordUpdate(at time.Time, actor, summary string) {
	ts := at.UTC()
	inc.UpdatedAt = ts
	inc.appendTimeline(ts, inc.State, actor, summary)
}

func (inc *Incident) appendTimeline(at time.Time, st State, actor, summary string) {
	// Compress consecutive identical updates into a single counted entry.
	if n := len(inc.Timeline); n > 0 {
		last := &inc.Timeline[n-1]
		if last.State == st && last.Actor == actor && last.Summary == summary {
			last.Count++
			last.LastAt = at
			return
		}
	}

	limit := inc.maxEntries
	if limit <= 0 {
		limit = defaults.MaxTimelineEntries
	}

	entry := TimelineEntry{
		At:      at,
		Count:   1,
		State:   st,
		Actor:   actor,
		Summary: summary,
	}

	if len(inc.Timeline) >= limit {
		// Preserve index 0 (initial opening entry) and shift remaining window left by 1.
		if limit > 1 {
			copy(inc.Timeline[1:], inc.Timeline[2:])
			inc.Timeline[limit-1] = entry
		} else {
			inc.Timeline[0] = entry
		}
		return
	}

	inc.Timeline = append(inc.Timeline, entry)
}

func allowedTransition(from, to State) bool {
	switch from {
	case StateOpen:
		return to == StateActive || to == StateClosed
	case StateActive:
		return to == StateMitigated || to == StateClosed
	case StateMitigated:
		return to == StateActive || to == StateClosed
	case StateClosed:
		return false
	default:
		return false
	}
}
