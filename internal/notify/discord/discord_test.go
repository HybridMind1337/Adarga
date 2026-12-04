package discord_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/kit/retry"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/notify/discord"
)

type capturedComponentsPayload struct {
	Username   string `json:"username"`
	Flags      int    `json:"flags"`
	Components []struct {
		Type        int `json:"type"`
		AccentColor int `json:"accent_color"`
		Components  []struct {
			Type    int    `json:"type"`
			Content string `json:"content"`
			Divider bool   `json:"divider"`
		} `json:"components"`
	} `json:"components"`
}

type capturedLegacyEmbedPayload struct {
	Embeds []struct {
		Title  string `json:"title"`
		Color  int    `json:"color"`
		Fields []struct {
			Name   string `json:"name"`
			Value  string `json:"value"`
			Inline bool   `json:"inline"`
		} `json:"fields"`
	} `json:"embeds"`
}

func TestDiscordComponentsV2RoutingAnd429Retry(t *testing.T) {
	t.Parallel()

	var critAttempts atomic.Int32
	var received capturedComponentsPayload
	var gotWithComponents atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.URL.Path == "/api/webhooks/111/crit-secret-token" {
			if r.URL.Query().Get("with_components") == "true" {
				gotWithComponents.Store(true)
			}
			n := critAttempts.Add(1)
			if n == 1 {
				w.Header().Set("Retry-After", "0.01")
				w.WriteHeader(http.StatusTooManyRequests)
				if _, writeErr := w.Write([]byte(`{"message":"rate limited","retry_after":0.01}`)); writeErr != nil {
					t.Errorf("write 429 body: %v", writeErr)
				}
				return
			}
			if unmarshalErr := json.Unmarshal(body, &received); unmarshalErr != nil {
				t.Errorf("unmarshal components v2 payload: %v", unmarshalErr)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/api/webhooks/222/warn-secret-token" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	n := discord.New(discord.Config{
		CriticalURL: srv.URL + "/api/webhooks/111/crit-secret-token",
		WarningURL:  srv.URL + "/api/webhooks/222/warn-secret-token",
		Hostname:    "Thor",
		Version:     "v1.1.0",
		HTTPClient:  srv.Client(),
		RetryPolicy: retry.Policy{
			MaxAttempts:  3,
			InitialDelay: 5 * time.Millisecond,
			MaxDelay:     50 * time.Millisecond,
			Clock:        clock.NewReal(),
		},
	})

	err := n.Send(t.Context(), notify.Event{
		ID:       "ev-1",
		Channel:  notify.ChannelCritical,
		Kind:     notify.EventIncidentOpen,
		Title:    "Attack Started: udp_flood",
		Hostname: "Thor",
		Fields: []notify.Field{
			{Name: "Host", Value: "Thor (203.0.113.10)", Inline: true},
			{Name: "Peak Traffic", Value: "120000 pps", Inline: true},
			{Name: "Action", Value: "XDP filter installed", Inline: false},
		},
		OccurredAt: time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Send after HTTP 429 retry failed: %v", err)
	}
	if critAttempts.Load() != 2 {
		t.Fatalf("critical webhook attempts = %d, want 2 (1x 429 + 1x 204)", critAttempts.Load())
	}
	if !gotWithComponents.Load() {
		t.Fatal("Components V2 request missing ?with_components=true query parameter")
	}
	if received.Flags != defaults.DiscordFlagIsComponentsV2 {
		t.Fatalf("flags = %d, want %d (IS_COMPONENTS_V2)", received.Flags, defaults.DiscordFlagIsComponentsV2)
	}
	if len(received.Components) != 1 ||
		received.Components[0].Type != defaults.DiscordComponentContainer ||
		received.Components[0].AccentColor != defaults.DiscordColorCritical {
		t.Fatalf("unexpected container payload: %+v", received)
	}

	var sawHeader, sawGrid, sawBlock, sawFooter, sawDivider bool
	for _, c := range received.Components[0].Components {
		if c.Type == defaults.DiscordComponentSeparator && c.Divider {
			sawDivider = true
		}
		if c.Type == defaults.DiscordComponentTextDisplay {
			if strings.Contains(c.Content, "## Attack Started: udp_flood") {
				sawHeader = true
			}
			if strings.Contains(c.Content, "**Peak Traffic** `120000 pps`") {
				sawGrid = true
			}
			if strings.Contains(c.Content, "**Action**\n> XDP filter installed") {
				sawBlock = true
			}
			if strings.Contains(c.Content, "Adarga v1.1.0") && strings.Contains(c.Content, "<t:") {
				sawFooter = true
			}
		}
	}
	if !sawHeader || !sawGrid || !sawBlock || !sawFooter || !sawDivider {
		t.Fatalf("missing Components V2 elements: header=%v grid=%v block=%v footer=%v divider=%v payload=%+v",
			sawHeader, sawGrid, sawBlock, sawFooter, sawDivider, received)
	}

	// Test(warning) hits warning webhook; Test(info) returns ErrNoWebhookConfigured when unset.
	if testErr := n.Test(t.Context(), notify.ChannelWarning); testErr != nil {
		t.Fatalf("Test(warning) failed: %v", testErr)
	}
	if infoErr := n.Test(t.Context(), notify.ChannelInfo); infoErr == nil {
		t.Fatal("Test(info) should fail when InfoURL is not configured")
	}
}

func TestDiscordLegacyEmbedFallback(t *testing.T) {
	t.Parallel()

	var received capturedLegacyEmbedPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("with_components") != "" {
			t.Errorf("legacy embed mode must not send with_components query param")
		}
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("read legacy embed body: %v", readErr)
			return
		}
		if err := json.Unmarshal(body, &received); err != nil {
			t.Errorf("unmarshal legacy embed: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	n := discord.New(discord.Config{
		CriticalURL:     srv.URL + "/api/webhooks/111/tok",
		UseLegacyEmbeds: true,
		HTTPClient:      srv.Client(),
	})
	if err := n.Send(t.Context(), notify.Event{
		ID:      "legacy-1",
		Channel: notify.ChannelCritical,
		Kind:    notify.EventIncidentOpen,
		Title:   "Legacy Alert",
		Fields:  []notify.Field{{Name: "Host", Value: "Thor", Inline: true}},
	}); err != nil {
		t.Fatalf("legacy Send failed: %v", err)
	}
	if len(received.Embeds) != 1 || received.Embeds[0].Color != defaults.DiscordColorCritical {
		t.Fatalf("unexpected legacy embed payload: %+v", received)
	}
}

func TestDiscordPermanent4xxDoesNotRetryAndRedactsSecret(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusNotFound)
		if _, writeErr := w.Write([]byte(`{"message":"Unknown Webhook https://discord.com/api/webhooks/999/SUPERSECRET"}`)); writeErr != nil {
			t.Errorf("write 404 body: %v", writeErr)
		}
	}))
	defer srv.Close()

	n := discord.New(discord.Config{
		CriticalURL: srv.URL + "/api/webhooks/999/SUPERSECRET",
		HTTPClient:  srv.Client(),
		RetryPolicy: retry.Policy{
			MaxAttempts:  4,
			InitialDelay: 5 * time.Millisecond,
			MaxDelay:     20 * time.Millisecond,
		},
	})

	err := n.Send(t.Context(), notify.Event{
		ID:      "ev-404",
		Channel: notify.ChannelCritical,
		Kind:    notify.EventIncidentOpen,
		Title:   "should fail permanently",
	})
	if err == nil {
		t.Fatal("expected HTTP 404 error")
	}
	if attempts.Load() != 1 {
		t.Fatalf("HTTP 404 retried %d times, want exactly 1 attempt", attempts.Load())
	}
	if strings.Contains(err.Error(), "SUPERSECRET") {
		t.Fatalf("webhook secret leaked in error: %v", err)
	}
}
