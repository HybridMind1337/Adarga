package respond_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/respond"
)

func TestCloudflareAutoEscalationAndFailOpenRestore(t *testing.T) {
	t.Parallel()

	var (
		mu     sync.Mutex
		levels []string
		rules  int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-secret-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/zones/zone-1/settings/security_level":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			levels = append(levels, body["value"])
			w.WriteHeader(http.StatusOK)
		case "/zones/zone-1/firewall/access_rules/rules":
			rules++
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cf := respond.NewCloudflareEscalator("cf-secret-token", "zone-1", srv.URL, srv.Client())
	t0 := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	// Engage twice -> only 1 PATCH under_attack sent.
	if err := cf.EngageUnderAttack(t.Context(), t0, 5*time.Minute); err != nil {
		t.Fatalf("EngageUnderAttack #1: %v", err)
	}
	if err := cf.EngageUnderAttack(t.Context(), t0.Add(time.Minute), 5*time.Minute); err != nil {
		t.Fatalf("EngageUnderAttack #2: %v", err)
	}
	if err := cf.ChallengeIP(t.Context(), netip.MustParseAddr("198.51.100.77"), "adarga L7 flood"); err != nil {
		t.Fatalf("ChallengeIP: %v", err)
	}

	// Not expired yet -> no restore.
	if restored, err := cf.RestoreIfExpired(t.Context(), t0.Add(3*time.Minute)); err != nil || restored {
		t.Fatalf("RestoreIfExpired before TTL = (%v, %v), want (false, nil)", restored, err)
	}
	// After expiry -> automatically restores to medium!
	if restored, err := cf.RestoreIfExpired(t.Context(), t0.Add(7*time.Minute)); err != nil || !restored {
		t.Fatalf("RestoreIfExpired after TTL = (%v, %v), want (true, nil)", restored, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(levels) != 2 || levels[0] != "under_attack" || levels[1] != "medium" || rules != 1 {
		t.Fatalf("unexpected cloudflare calls: levels=%v rules=%d", levels, rules)
	}
}
