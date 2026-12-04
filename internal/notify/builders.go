package notify

import (
	"fmt"
	"strings"
	"time"

	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/incident"
)

// HostMeta identifies the VPS originating notifications.
type HostMeta struct {
	Hostname string
	HostIP   string
}

// SourceDetail enriches a top offending IP with optional ASN/organization metadata.
type SourceDetail struct {
	Addr  string
	ASN   uint32
	ASOrg string
}

// DailyReport summarizes 24-hour protection telemetry for the daily Discord digest.
type DailyReport struct {
	PeriodStart     time.Time
	PeriodEnd       time.Time
	TotalIncidents  int
	ActiveIncidents int
	TotalBans       uint64
	ActiveBans      int
	DroppedPackets  uint64
	Uptime          time.Duration
}

// BuildIncidentEvent formats an Incident lifecycle transition (open/update/mitigated/closed)
// with deterministic ordered embed fields.
func BuildIncidentEvent(
	meta HostMeta,
	inc *incident.Incident,
	kind EventKind,
	actionSummary string,
	sources []SourceDetail,
	at time.Time,
) Event {
	ch := channelForSeverity(inc.Severity)
	if kind == EventIncidentClosed || kind == EventIncidentMitigated {
		ch = ChannelInfo
		if inc.Severity == detect.SeverityCritical {
			ch = ChannelWarning
		}
	}

	dur := at.Sub(inc.OpenedAt)
	if !inc.ClosedAt.IsZero() {
		dur = inc.ClosedAt.Sub(inc.OpenedAt)
	}
	if dur < 0 {
		dur = 0
	}

	fields := []Field{
		{Name: "Host", Value: formatHost(meta), Inline: true},
		{Name: "Attack Type", Value: inc.Category.String(), Inline: true},
		{Name: "State", Value: inc.State.String(), Inline: true},
		{Name: "Target", Value: formatIncidentTarget(inc), Inline: true},
		{Name: "Peak Traffic", Value: fmt.Sprintf("%d pps / %s", inc.Stats.PeakPPS, formatBitrate(inc.Stats.PeakBPS)), Inline: true},
		{Name: "Duration", Value: dur.Round(time.Second).String(), Inline: true},
	}
	if actionSummary != "" {
		fields = append(fields, Field{Name: "Action", Value: actionSummary, Inline: false})
	}
	if len(sources) > 0 {
		fields = append(fields, Field{Name: "Top Sources", Value: formatSources(sources), Inline: false})
	}
	if inc.Stats.BlockedCount > 0 || len(inc.Stats.Signatures) > 0 {
		summary := fmt.Sprintf("Blocked: %d", inc.Stats.BlockedCount)
		if len(inc.Stats.Signatures) > 0 {
			summary += " | Signatures: " + strings.Join(inc.Stats.Signatures, ", ")
		}
		fields = append(fields, Field{Name: "Mitigation Summary", Value: summary, Inline: false})
	}

	return Event{
		ID:         fmt.Sprintf("%s:%s:%d", inc.ID, kind, at.UnixNano()),
		Channel:    ch,
		Kind:       kind,
		Title:      incidentTitle(kind, inc),
		Hostname:   meta.Hostname,
		HostIP:     meta.HostIP,
		DedupeKey:  fmt.Sprintf("inc:%s:%s", inc.ID, kind),
		Fields:     fields,
		OccurredAt: at.UTC(),
	}
}

// BuildDiscoverySummaryEvent builds the initial zero-config discovery report,
// listing active whitelisted admin sessions and suggested historical admin IPs
// for explicit operator confirmation.
func BuildDiscoverySummaryEvent(meta HostMeta, inv discovery.Inventory, at time.Time) Event {
	ch := ChannelInfo
	if inv.Firewall.ObserveOnly {
		ch = ChannelWarning
	}

	activeAdmins := make([]string, 0, len(inv.ActiveAdminIPs))
	for _, a := range inv.ActiveAdminIPs {
		activeAdmins = append(activeAdmins, fmt.Sprintf("%s (%s)", a.IP, a.Source))
	}
	suggestedAdmins := make([]string, 0, len(inv.SuggestedAdminIPs))
	for _, s := range inv.SuggestedAdminIPs {
		suggestedAdmins = append(suggestedAdmins, fmt.Sprintf("%s (%s)", s.IP, s.Source))
	}

	fields := []Field{
		{Name: "Host", Value: formatHost(meta), Inline: true},
		{Name: "System", Value: fmt.Sprintf("%s %s (kernel %s, %s)", inv.System.Distro, inv.System.DistroVersion, inv.System.KernelRelease, inv.System.Virtualization), Inline: true},
		{Name: "Firewall", Value: fmt.Sprintf("%s (observe_only=%t)", inv.Firewall.Recommended, inv.Firewall.ObserveOnly), Inline: true},
		{Name: "Capture Candidate", Value: fmt.Sprintf("xdp=%s, egress=%s", inv.System.XDP, inv.System.EgressHook), Inline: true},
		{Name: "Services / Containers", Value: fmt.Sprintf("%d services, %d containers", len(inv.Services), len(inv.Containers)), Inline: true},
		{Name: "Whitelisted Admin Sessions", Value: joinOrNone(activeAdmins), Inline: false},
	}
	if len(suggestedAdmins) > 0 {
		fields = append(fields, Field{
			Name:   "Suggested Admin IPs (Not Auto-Whitelisted)",
			Value:  strings.Join(suggestedAdmins, ", ") + "\nRun `adarga whitelist add <ip>` to approve.",
			Inline: false,
		})
	}
	if len(inv.Firewall.Warnings) > 0 {
		fields = append(fields, Field{
			Name:   "Warnings",
			Value:  strings.Join(inv.Firewall.Warnings, "\n"),
			Inline: false,
		})
	}

	return Event{
		ID:         fmt.Sprintf("discovery:%d", at.UnixNano()),
		Channel:    ch,
		Kind:       EventDiscoverySummary,
		Title:      "Adarga Environment Discovery Complete",
		Hostname:   meta.Hostname,
		HostIP:     meta.HostIP,
		Fields:     fields,
		OccurredAt: at.UTC(),
	}
}

// BuildDailyReportEvent creates a 24-hour operational summary event.
func BuildDailyReportEvent(meta HostMeta, rep DailyReport, at time.Time) Event {
	return Event{
		ID:       fmt.Sprintf("daily:%s", at.UTC().Format("2006-01-02")),
		Channel:  ChannelInfo,
		Kind:     EventDailyReport,
		Title:    "Adarga Daily Protection Report",
		Hostname: meta.Hostname,
		HostIP:   meta.HostIP,
		Fields: []Field{
			{Name: "Host", Value: formatHost(meta), Inline: true},
			{Name: "Uptime", Value: rep.Uptime.Round(time.Minute).String(), Inline: true},
			{Name: "Incidents (24h)", Value: fmt.Sprintf("%d total (%d active)", rep.TotalIncidents, rep.ActiveIncidents), Inline: true},
			{Name: "Bans", Value: fmt.Sprintf("%d issued (%d active)", rep.TotalBans, rep.ActiveBans), Inline: true},
			{Name: "Dropped Packets", Value: fmt.Sprintf("%d", rep.DroppedPackets), Inline: true},
		},
		OccurredAt: at.UTC(),
	}
}

// BuildLifecycleEvent creates startup, shutdown, update, or kernel-warning events.
func BuildLifecycleEvent(meta HostMeta, kind EventKind, ch Channel, title, summary string, at time.Time) Event {
	return Event{
		ID:       fmt.Sprintf("%s:%d", kind, at.UnixNano()),
		Channel:  ch,
		Kind:     kind,
		Title:    title,
		Summary:  summary,
		Hostname: meta.Hostname,
		HostIP:   meta.HostIP,
		Fields: []Field{
			{Name: "Host", Value: formatHost(meta), Inline: true},
			{Name: "Details", Value: summary, Inline: false},
		},
		OccurredAt: at.UTC(),
	}
}

func channelForSeverity(sev detect.Severity) Channel {
	switch sev {
	case detect.SeverityCritical:
		return ChannelCritical
	case detect.SeverityWarning:
		return ChannelWarning
	default:
		return ChannelInfo
	}
}

func incidentTitle(kind EventKind, inc *incident.Incident) string {
	prefix := "Incident"
	switch kind {
	case EventIncidentOpen:
		prefix = "Attack Started"
	case EventIncidentUpdate:
		prefix = "Attack Ongoing"
	case EventIncidentMitigated:
		prefix = "Attack Mitigated"
	case EventIncidentClosed:
		prefix = "Attack Ended"
	}
	return fmt.Sprintf("%s: %s (%s)", prefix, inc.Category, inc.ServiceID)
}

func formatIncidentTarget(inc *incident.Incident) string {
	if inc.DstPort > 0 {
		return fmt.Sprintf("%s:%d (%s)", inc.Transport, inc.DstPort, inc.Direction)
	}
	return fmt.Sprintf("%s (%s)", inc.ServiceID, inc.Direction)
}
