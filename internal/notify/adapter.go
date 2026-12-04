package notify

import (
	"context"
	"fmt"
	"strings"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/respond"
)

const (
	bitsPerMbps = 1_000_000.0
	bitsPerKbps = 1_000.0
)

// RespondAlertAdapter bridges respond.AlertSink into a notify.Event submitter
// (e.g. *Dispatcher) for panic, resume, observe-only, and stale admin alerts.
type RespondAlertAdapter struct {
	Meta    HostMeta
	Submit  func(ctx context.Context, ev Event) error
	OnError func(err error)
}

// Notify converts a respond.Alert into a structured notify.Event and submits it.
func (a *RespondAlertAdapter) Notify(ctx context.Context, alert respond.Alert) {
	if a == nil || a.Submit == nil {
		return
	}
	ch := ChannelWarning
	kind := EventKernelWarning
	switch alert.Kind {
	case respond.AlertPanicDisabled:
		ch = ChannelCritical
	case respond.AlertProtectionResumed:
		ch = ChannelInfo
		kind = EventStartup
	case respond.AlertObserveOnlyNoAdmin, respond.AlertStaleAdminSessions:
		ch = ChannelWarning
	}

	fields := []Field{
		{Name: "Host", Value: formatHost(a.Meta), Inline: true},
		{Name: "Summary", Value: alert.Summary, Inline: false},
	}
	if len(alert.Targets) > 0 {
		fields = append(fields, Field{Name: "Targets", Value: strings.Join(alert.Targets, ", "), Inline: false})
	}
	err := a.Submit(ctx, Event{
		ID:         fmt.Sprintf("respond:%d:%d", alert.Kind, alert.Timestamp.UnixNano()),
		Channel:    ch,
		Kind:       kind,
		Title:      alert.Title,
		Summary:    alert.Summary,
		Hostname:   a.Meta.Hostname,
		HostIP:     a.Meta.HostIP,
		Fields:     fields,
		OccurredAt: alert.Timestamp.UTC(),
	})
	if err != nil && a.OnError != nil {
		a.OnError(err)
	}
}

func formatHost(meta HostMeta) string {
	switch {
	case meta.Hostname != "" && meta.HostIP != "":
		return fmt.Sprintf("%s (%s)", meta.Hostname, meta.HostIP)
	case meta.Hostname != "":
		return meta.Hostname
	case meta.HostIP != "":
		return meta.HostIP
	default:
		return "unknown"
	}
}

func formatBitrate(bps uint64) string {
	f := float64(bps)
	switch {
	case f >= bitsPerMbps:
		return fmt.Sprintf("%.2f Mbps", f/bitsPerMbps)
	case f >= bitsPerKbps:
		return fmt.Sprintf("%.1f Kbps", f/bitsPerKbps)
	default:
		return fmt.Sprintf("%d bps", bps)
	}
}

func formatSources(sources []SourceDetail) string {
	limit := min(len(sources), defaults.NotifyMaxBatchSampleTargets)
	parts := make([]string, 0, limit)
	for i := range limit {
		s := sources[i]
		switch {
		case s.ASN > 0 && s.ASOrg != "":
			parts = append(parts, fmt.Sprintf("%s (AS%d %s)", s.Addr, s.ASN, s.ASOrg))
		case s.ASN > 0:
			parts = append(parts, fmt.Sprintf("%s (AS%d)", s.Addr, s.ASN))
		default:
			parts = append(parts, s.Addr)
		}
	}
	if len(sources) > limit {
		parts = append(parts, fmt.Sprintf("+%d more", len(sources)-limit))
	}
	return strings.Join(parts, ", ")
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}
