package discord

import (
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/notify"
)

const (
	ellipsisSuffix = "..."
	floatBitSize   = 64
)

type webhookPayload struct {
	Username string         `json:"username,omitempty"`
	Embeds   []discordEmbed `json:"embeds"`
}

type discordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	Color       int            `json:"color"`
	Fields      []discordField `json:"fields,omitempty"`
	Footer      *discordFooter `json:"footer,omitempty"`
	Timestamp   string         `json:"timestamp,omitempty"`
}

type discordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type discordFooter struct {
	Text string `json:"text"`
}

type rateLimitBody struct {
	RetryAfter float64 `json:"retry_after"`
}

func (n *Notifier) buildPayload(ev notify.Event) webhookPayload {
	limit := min(len(ev.Fields), defaults.DiscordMaxFields)
	fields := make([]discordField, 0, limit)
	for i := range limit {
		f := ev.Fields[i]
		name := truncate(strings.TrimSpace(f.Name), defaults.DiscordMaxFieldNameLen)
		val := truncate(strings.TrimSpace(f.Value), defaults.DiscordMaxFieldValueLen)
		if name == "" || val == "" {
			continue
		}
		fields = append(fields, discordField{
			Name:   name,
			Value:  val,
			Inline: f.Inline,
		})
	}

	footerText := "Adarga"
	if ev.Hostname != "" {
		footerText = "Adarga | " + ev.Hostname
	}
	ts := ""
	if !ev.OccurredAt.IsZero() {
		ts = ev.OccurredAt.UTC().Format(time.RFC3339)
	}

	return webhookPayload{
		Username: n.cfg.Username,
		Embeds: []discordEmbed{{
			Title:       truncate(ev.Title, defaults.DiscordMaxTitleLen),
			Description: truncate(ev.Summary, defaults.DiscordMaxFieldValueLen),
			Color:       embedColor(ev),
			Fields:      fields,
			Footer:      &discordFooter{Text: footerText},
			Timestamp:   ts,
		}},
	}
}

func embedColor(ev notify.Event) int {
	if ev.Kind == notify.EventIncidentClosed || ev.Kind == notify.EventIncidentMitigated {
		return defaults.DiscordColorResolved
	}
	switch ev.Channel {
	case notify.ChannelCritical:
		return defaults.DiscordColorCritical
	case notify.ChannelWarning:
		return defaults.DiscordColorWarning
	default:
		return defaults.DiscordColorInfo
	}
}

func parseRetryAfter(header string, body []byte, now time.Time) time.Duration {
	if hdr := strings.TrimSpace(header); hdr != "" {
		if secs, err := strconv.ParseFloat(hdr, floatBitSize); err == nil && secs > 0 && !math.IsNaN(secs) {
			return time.Duration(secs * float64(time.Second))
		}
		if t, err := http.ParseTime(hdr); err == nil {
			if d := t.Sub(now); d > 0 {
				return d
			}
		}
	}
	var rl rateLimitBody
	if err := json.Unmarshal(body, &rl); err == nil && rl.RetryAfter > 0 {
		return time.Duration(rl.RetryAfter * float64(time.Second))
	}
	return defaults.RetryInitialDelay
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= len(ellipsisSuffix) {
		return s[:maxLen]
	}
	return s[:maxLen-len(ellipsisSuffix)] + ellipsisSuffix
}
