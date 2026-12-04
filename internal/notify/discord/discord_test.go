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

type capturedEmbedPayload struct {
	Username string `json:"username"`
	Embeds   []struct {
		Title  string `json:"title"`
		Color  int    `json:"color"`
		Fields []struct {
			Name   string `json:"name"`
			Value  string `json:"value"`
			Inline bool   `json:"inline"`
		} `json:"fields"`
		Footer struct {
			Text string `json:"text"`
		} `json:"footer"`
	} `json:"embeds"`
}

func TestDiscordSendEmbedRoutingAnd429Retry(t *testing.T) {
	t.Parallel()

	var critAttempts atomic.Int32
	var received capturedEmbedPayload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.URL.Path == "/api/webhooks/111/crit-secret-token" {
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
				t.Errorf("unmarshal embed: %v", unmarshalErr)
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
		Hostname: "vps-bg-1",
		Fields: []notify.Field{
			{Name: "Host", Value: "vps-bg-1", Inline: true},
			{Name: "Peak Traffic", Value: "120000 pps", Inline: true},
		},
		OccurredAt: time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Send after HTTP 429 retry failed: %v", err)
	}
	if critAttempts.Load() != 2 {
		t.Fatalf("critical webhook attempts = %d, want 2 (1x 429 + 1x 204)", critAttempts.Load())
	}
	if len(received.Embeds) != 1 || received.Embeds[0].Color != defaults.DiscordColorCritical {
		t.Fatalf("unexpected embed payload: %+v", received)
	}
	if len(received.Embeds[0].Fields) != 2 || received.Embeds[0].Fields[0].Name != "Host" || received.Embeds[0].Fields[1].Name != "Peak Traffic" {
		t.Fatalf("embed field ordering not preserved: %+v", received.Embeds[0].Fields)
	}

	// Test(warning) hits warning webhook; Test(info) returns ErrNoWebhookConfigured when unset.
	if testErr := n.Test(t.Context(), notify.ChannelWarning); testErr != nil {
		t.Fatalf("Test(warning) failed: %v", testErr)
	}
	if infoErr := n.Test(t.Context(), notify.ChannelInfo); infoErr == nil {
		t.Fatal("Test(info) should fail when InfoURL is not configured")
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
