package discord

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/notify"
)

const (
	inlineFieldsPerRow = 2
	footerPartsCap     = 3
)

type componentsV2Payload struct {
	Username   string               `json:"username,omitempty"`
	Flags      int                  `json:"flags"`
	Components []containerComponent `json:"components"`
}

type containerComponent struct {
	Type        int   `json:"type"`
	AccentColor int   `json:"accent_color,omitempty"`
	Components  []any `json:"components"`
}

type textDisplayComponent struct {
	Type    int    `json:"type"`
	Content string `json:"content"`
}

type separatorComponent struct {
	Type    int  `json:"type"`
	Divider bool `json:"divider"`
	Spacing int  `json:"spacing"`
}

func (n *Notifier) buildComponentsV2Payload(ev notify.Event) componentsV2Payload {
	var children []any

	// 1. Header block: muted eyebrow metadata + bold title + optional summary.
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "-# ADARGA  •  %s  •  %s\n## %s",
		severityBadge(ev),
		kindLabel(ev.Kind),
		truncate(strings.TrimSpace(ev.Title), defaults.DiscordMaxTitleLen),
	)
	if sum := strings.TrimSpace(ev.Summary); sum != "" {
		fmt.Fprintf(&hdr, "\n%s", truncate(sum, defaults.DiscordMaxFieldValueLen))
	}
	children = append(children, textDisplayComponent{
		Type:    defaults.DiscordComponentTextDisplay,
		Content: hdr.String(),
	})

	inlineFields, blockFields := splitFields(ev.Fields)

	// 2. Compact telemetry grid (2 metrics per line with monospaced code pills).
	if len(inlineFields) > 0 {
		children = append(children, newDivider(), textDisplayComponent{
			Type:    defaults.DiscordComponentTextDisplay,
			Content: truncate(formatInlineGrid(inlineFields), defaults.DiscordMaxTextDisplayLen),
		})
	}

	// 3. Detailed context sections (Action, Top Sources, Warnings, Admin suggestions).
	if len(blockFields) > 0 {
		children = append(children, newDivider(), textDisplayComponent{
			Type:    defaults.DiscordComponentTextDisplay,
			Content: truncate(formatDetailBlocks(blockFields), defaults.DiscordMaxTextDisplayLen),
		})
	}

	// 4. Footer with version, hostname, and native Discord localized + relative timestamps.
	children = append(children, newDivider(), textDisplayComponent{
		Type:    defaults.DiscordComponentTextDisplay,
		Content: n.formatFooter(ev),
	})

	return componentsV2Payload{
		Username: n.cfg.Username,
		Flags:    defaults.DiscordFlagIsComponentsV2,
		Components: []containerComponent{{
			Type:        defaults.DiscordComponentContainer,
			AccentColor: embedColor(ev),
			Components:  children,
		}},
	}
}

func newDivider() separatorComponent {
	return separatorComponent{
		Type:    defaults.DiscordComponentSeparator,
		Divider: true,
		Spacing: defaults.DiscordSeparatorSpacingSmall,
	}
}

func splitFields(raw []notify.Field) (inlineFields, blockFields []notify.Field) {
	limit := min(len(raw), defaults.DiscordMaxFields)
	for i := range limit {
		f := raw[i]
		name := strings.TrimSpace(f.Name)
		val := strings.TrimSpace(f.Value)
		if name == "" || val == "" {
			continue
		}
		cleaned := notify.Field{Name: name, Value: val, Inline: f.Inline}
		if f.Inline {
			inlineFields = append(inlineFields, cleaned)
		} else {
			blockFields = append(blockFields, cleaned)
		}
	}
	return inlineFields, blockFields
}

func formatInlineGrid(fields []notify.Field) string {
	var b strings.Builder
	for i, f := range fields {
		if i > 0 {
			if i%inlineFieldsPerRow == 0 {
				b.WriteByte('\n')
			} else {
				b.WriteString("   •   ")
			}
		}
		pill := sanitizeInlinePill(truncate(f.Value, defaults.DiscordMaxFieldNameLen))
		fmt.Fprintf(&b, "**%s** `%s`", f.Name, pill)
	}
	return b.String()
}

func formatDetailBlocks(fields []notify.Field) string {
	var b strings.Builder
	for i, f := range fields {
		if i > 0 {
			b.WriteString("\n\n")
		}
		fmt.Fprintf(&b, "**%s**\n", f.Name)
		val := truncate(f.Value, defaults.DiscordMaxFieldValueLen)
		lines := strings.Split(val, "\n")
		for li, ln := range lines {
			if li > 0 {
				b.WriteByte('\n')
			}
			b.WriteString("> ")
			b.WriteString(ln)
		}
	}
	return b.String()
}

func (n *Notifier) formatFooter(ev notify.Event) string {
	parts := make([]string, 0, footerPartsCap)
	ver := strings.TrimSpace(n.cfg.Version)
	if ver != "" {
		parts = append(parts, "Adarga "+ver)
	} else {
		parts = append(parts, "Adarga")
	}

	host := strings.TrimSpace(ev.Hostname)
	if host == "" {
		host = strings.TrimSpace(n.cfg.Hostname)
	}
	if host != "" {
		parts = append(parts, host)
	}
	if !ev.OccurredAt.IsZero() {
		unix := ev.OccurredAt.UTC().Unix()
		parts = append(parts, fmt.Sprintf("<t:%d:f> (<t:%d:R>)", unix, unix))
	}
	return "-# " + strings.Join(parts, "  •  ")
}

func severityBadge(ev notify.Event) string {
	if ev.Kind == notify.EventIncidentClosed || ev.Kind == notify.EventIncidentMitigated {
		return "RESOLVED"
	}
	switch ev.Channel {
	case notify.ChannelCritical:
		return "CRITICAL"
	case notify.ChannelWarning:
		return "WARNING"
	default:
		return "INFO"
	}
}

func kindLabel(k notify.EventKind) string {
	switch k {
	case notify.EventIncidentOpen:
		return "ATTACK DETECTED"
	case notify.EventIncidentUpdate:
		return "INCIDENT UPDATE"
	case notify.EventIncidentMitigated:
		return "ATTACK MITIGATED"
	case notify.EventIncidentClosed:
		return "INCIDENT RESOLVED"
	case notify.EventBanSummary:
		return "BAN SUMMARY"
	case notify.EventStartup:
		return "SYSTEM STATUS"
	case notify.EventDiscoverySummary:
		return "HOST DISCOVERY"
	case notify.EventShutdown:
		return "SYSTEM SHUTDOWN"
	case notify.EventUpdate:
		return "SOFTWARE UPDATE"
	case notify.EventDailyReport:
		return "DAILY REPORT"
	case notify.EventKernelWarning:
		return "OPERATIONAL NOTICE"
	default:
		return "NOTIFICATION"
	}
}

func sanitizeInlinePill(s string) string {
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func withComponentsQuery(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set("with_components", "true")
	u.RawQuery = q.Encode()
	return u.String()
}
