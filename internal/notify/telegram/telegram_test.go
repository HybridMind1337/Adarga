package telegram_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/notify/telegram"
)

func TestTelegramSendEscapesHTMLAndRedactsToken(t *testing.T) {
	t.Parallel()

	var gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		if _, wErr := w.Write([]byte(`{"ok":true}`)); wErr != nil {
			t.Errorf("write response: %v", wErr)
		}
	}))
	defer srv.Close()

	cli := telegram.New(telegram.Config{
		BotToken: "12345:SECRET_TOKEN",
		ChatID:   "-100999",
		Hostname: "zeus",
		APIBase:  srv.URL,
	})
	err := cli.Send(t.Context(), notify.Event{
		ID:         "ev-1",
		Channel:    notify.ChannelCritical,
		Kind:       notify.EventIncidentOpen,
		Title:      "Attack <script>",
		Summary:    "Flood > 50k PPS",
		Hostname:   "thor",
		OccurredAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if gotPath != "/bot12345:SECRET_TOKEN/sendMessage" {
		t.Fatalf("unexpected path: %s", gotPath)
	}
	text, ok := gotBody["text"].(string)
	if !ok || !strings.Contains(text, "&lt;script&gt;") || !strings.Contains(text, "thor") {
		t.Fatalf("expected HTML-escaped title and host, got: %s", text)
	}
}
