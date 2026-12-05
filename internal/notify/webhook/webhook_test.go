package webhook_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/notify/webhook"
)

func TestWebhookSendAndHMACSignature(t *testing.T) {
	t.Parallel()

	const secret = "super-secret-signing-key"
	var gotSig, gotEvent, gotChannel string
	var gotRaw []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Adarga-Signature-256")
		gotEvent = r.Header.Get("X-Adarga-Event")
		gotChannel = r.Header.Get("X-Adarga-Channel")
		var readErr error
		gotRaw, readErr = io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("read body: %v", readErr)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cli := webhook.New(webhook.Config{
		URL:      srv.URL,
		Secret:   secret,
		Hostname: "zeus",
	})
	multi := notify.NewMulti(cli, nil)
	if err := multi.Send(t.Context(), notify.Event{
		ID:         "ev-wh-1",
		Channel:    notify.ChannelWarning,
		Kind:       notify.EventBanSummary,
		Title:      "Ban Batch",
		OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("Send: %v", err)
	}

	wantSig := "sha256=" + webhook.SignPayload(gotRaw, secret)
	if gotSig != wantSig {
		t.Fatalf("signature mismatch: got %q want %q", gotSig, wantSig)
	}
	if gotEvent != "ban_summary" || gotChannel != "warning" {
		t.Fatalf("unexpected headers: event=%q channel=%q", gotEvent, gotChannel)
	}
}
