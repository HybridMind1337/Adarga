package respond_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/respond"
)

func TestUpstreamEscalatorExaBGPHetznerAndScrubWebhook(t *testing.T) {
	t.Parallel()

	pipeFile := filepath.Join(t.TempDir(), "exabgp.cmd")
	if err := os.WriteFile(pipeFile, nil, 0o600); err != nil {
		t.Fatalf("create pipe file: %v", err)
	}

	var gotWebhookActions []string
	var gotHetznerCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/firewalls/"):
			gotHetznerCalls++
			w.WriteHeader(http.StatusCreated)
		case r.URL.Path == "/scrub":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
				if act, ok := body["action"].(string); ok {
					gotWebhookActions = append(gotWebhookActions, act)
				}
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	esc := respond.NewUpstreamEscalator(respond.UpstreamConfig{
		HetznerToken:      "hz-tok",
		HetznerFirewallID: "99",
		HetznerAPIBase:    srv.URL,
		ExaBGPPipePath:    pipeFile,
		BGPCommunity:      "65535:666",
		ScrubWebhookURL:   srv.URL + "/scrub",
		ScrubWebhookKey:   "scrub-secret",
		HostPublicIP:      "203.0.113.10",
	})
	if !esc.Enabled() {
		t.Fatal("expected UpstreamEscalator to be enabled")
	}

	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	if err := esc.Engage(t.Context(), now, 10*time.Minute, "uplink saturated 95%"); err != nil {
		t.Fatalf("Engage: %v", err)
	}
	raw1, err := os.ReadFile(pipeFile)
	if err != nil || !strings.Contains(string(raw1), "announce route 203.0.113.10/32 next-hop self community [65535:666]") {
		t.Fatalf("expected ExaBGP announce line, got %q (err=%v)", string(raw1), err)
	}

	// Restore automatically after fail-open TTL expires.
	restored, err := esc.RestoreIfExpired(t.Context(), now.Add(11*time.Minute))
	if err != nil || !restored {
		t.Fatalf("RestoreIfExpired = (%t, %v), want (true, nil)", restored, err)
	}
	raw2, err := os.ReadFile(pipeFile)
	if err != nil || !strings.Contains(string(raw2), "withdraw route 203.0.113.10/32") {
		t.Fatalf("expected ExaBGP withdraw line, got %q (err=%v)", string(raw2), err)
	}
	if gotHetznerCalls != 2 || len(gotWebhookActions) != 2 || gotWebhookActions[0] != "engage" || gotWebhookActions[1] != "restore" {
		t.Fatalf("unexpected upstream calls: hetzner=%d webhook=%v", gotHetznerCalls, gotWebhookActions)
	}
}
