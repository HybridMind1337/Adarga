// Package notify defines Adarga's notification contracts, typed channels and
// event kinds, embed field builders, ban aggregation/deduplication, and a
// priority delivery dispatcher with persistent bbolt backing for critical alerts.
package notify

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Channel routes notifications by operational urgency.
type Channel uint8

const (
	ChannelCritical Channel = iota + 1
	ChannelWarning
	ChannelInfo
)

// String returns the canonical channel name.
func (c Channel) String() string {
	switch c {
	case ChannelCritical:
		return "critical"
	case ChannelWarning:
		return "warning"
	case ChannelInfo:
		return "info"
	default:
		return fmt.Sprintf("channel(%d)", uint8(c))
	}
}

// MarshalText serializes Channel as text.
func (c Channel) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// UnmarshalText decodes Channel from its canonical name.
func (c *Channel) UnmarshalText(text []byte) error {
	switch string(text) {
	case "critical":
		*c = ChannelCritical
	case "warning":
		*c = ChannelWarning
	case "info":
		*c = ChannelInfo
	default:
		return fmt.Errorf("unknown notify channel %q", string(text))
	}
	return nil
}

// ParseChannel parses a channel name ("critical", "warning", "info").
func ParseChannel(raw string) (Channel, error) {
	var ch Channel
	if err := ch.UnmarshalText([]byte(raw)); err != nil {
		return 0, err
	}
	return ch, nil
}

// EventKind classifies the operational event represented by a notification.
type EventKind uint8

const (
	EventIncidentOpen EventKind = iota + 1
	EventIncidentUpdate
	EventIncidentMitigated
	EventIncidentClosed
	EventBanSummary
	EventStartup
	EventDiscoverySummary
	EventShutdown
	EventUpdate
	EventDailyReport
	EventKernelWarning
)

// String returns the canonical event kind label.
func (k EventKind) String() string {
	switch k {
	case EventIncidentOpen:
		return "incident_open"
	case EventIncidentUpdate:
		return "incident_update"
	case EventIncidentMitigated:
		return "incident_mitigated"
	case EventIncidentClosed:
		return "incident_closed"
	case EventBanSummary:
		return "ban_summary"
	case EventStartup:
		return "startup"
	case EventDiscoverySummary:
		return "discovery_summary"
	case EventShutdown:
		return "shutdown"
	case EventUpdate:
		return "update"
	case EventDailyReport:
		return "daily_report"
	case EventKernelWarning:
		return "kernel_warning"
	default:
		return fmt.Sprintf("event_kind(%d)", uint8(k))
	}
}

// MarshalText serializes EventKind as text.
func (k EventKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText decodes EventKind from its canonical label.
func (k *EventKind) UnmarshalText(text []byte) error {
	switch string(text) {
	case "incident_open":
		*k = EventIncidentOpen
	case "incident_update":
		*k = EventIncidentUpdate
	case "incident_mitigated":
		*k = EventIncidentMitigated
	case "incident_closed":
		*k = EventIncidentClosed
	case "ban_summary":
		*k = EventBanSummary
	case "startup":
		*k = EventStartup
	case "discovery_summary":
		*k = EventDiscoverySummary
	case "shutdown":
		*k = EventShutdown
	case "update":
		*k = EventUpdate
	case "daily_report":
		*k = EventDailyReport
	case "kernel_warning":
		*k = EventKernelWarning
	default:
		return fmt.Errorf("unknown event kind %q", string(text))
	}
	return nil
}

// Field preserves deterministic embed ordering and inline layout.
type Field struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

// Event is a structured, notifier-agnostic operational alert.
type Event struct {
	ID         string    `json:"id"`
	Channel    Channel   `json:"channel"`
	Kind       EventKind `json:"kind"`
	Title      string    `json:"title"`
	Summary    string    `json:"summary,omitempty"`
	Hostname   string    `json:"hostname,omitempty"`
	HostIP     string    `json:"host_ip,omitempty"`
	DedupeKey  string    `json:"dedupe_key,omitempty"`
	Fields     []Field   `json:"fields,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
}

// Notifier delivers structured events to an external sink (e.g. Discord webhooks).
type Notifier interface {
	Name() string
	Send(ctx context.Context, event Event) error
	Test(ctx context.Context, channel Channel) error
}

// Factory constructs a Notifier instance.
type Factory func() Notifier

var (
	factoriesMu sync.RWMutex
	factories   []Factory
)

// Register adds a notifier factory to the package registry.
func Register(f Factory) {
	if f == nil {
		return
	}
	factoriesMu.Lock()
	defer factoriesMu.Unlock()
	factories = append(factories, f)
}

// Factories returns a snapshot of registered notifier factories.
func Factories() []Factory {
	factoriesMu.RLock()
	defer factoriesMu.RUnlock()
	out := make([]Factory, len(factories))
	copy(out, factories)
	return out
}
