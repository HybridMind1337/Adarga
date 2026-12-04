package intel_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hybridmind1337/adarga/internal/intel"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

func TestIntelFeedsPrecedenceOfflineCacheAndTorFlag(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "adarga.db")
	st, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	}()

	var poisonFireHOL atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body string
		switch r.URL.Path {
		case "/drop_v4.json":
			body = "{\"cidr\":\"198.51.100.0/24\",\"sblid\":\"SBL1\"}\n{\"cidr\":\"203.0.113.0/24\",\"sblid\":\"SBL2\"}\n{\"type\":\"metadata\",\"timestamp\":1700000000}\n"
		case "/drop_v6.json":
			body = "{\"cidr\":\"2001:db8:bad::/48\",\"sblid\":\"SBL6\"}\n{\"cidr\":\"2001:db8:cafe::/48\",\"sblid\":\"SBL7\"}\n"
		case "/firehol.netset":
			if poisonFireHOL.Load() {
				body = "<html><body>502 Bad Gateway</body></html>"
			} else {
				// Includes RFC1918 10.0.0.0/8 (just like real FireHOL L1!) + public attacker range.
				body = "# FireHOL L1\n10.0.0.0/8\n192.0.2.0/24\n"
			}
		case "/tor.txt":
			body = "# Tor Exits\n198.18.0.55\n198.18.0.56\n"
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if _, writeErr := w.Write([]byte(body)); writeErr != nil {
			t.Errorf("write feed %s: %v", r.URL.Path, writeErr)
		}
	}))
	defer srv.Close()

	wl, err := whitelist.New(ctx, nil, nil)
	if err != nil {
		t.Fatalf("new whitelist: %v", err)
	}
	if wlErr := wl.Add(ctx, netip.MustParsePrefix("198.51.100.7/32"), "admin"); wlErr != nil {
		t.Fatalf("add whitelist: %v", wlErr)
	}

	eng := intel.NewEngine(intel.Config{
		SpamhausV4URL:   srv.URL + "/drop_v4.json",
		SpamhausV6URL:   srv.URL + "/drop_v6.json",
		FireHOLURL:      srv.URL + "/firehol.netset",
		TorExitURL:      srv.URL + "/tor.txt",
		MinValidEntries: 2,
		Whitelist:       wl,
		LocalSubnets:    []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")},
		Store:           st,
		HTTPClient:      srv.Client(),
	})

	if refErr := eng.Refresh(ctx); refErr != nil {
		t.Fatalf("Refresh failed: %v", refErr)
	}

	// 1. Spamhaus IPv4 match on public attacker.
	if m := eng.Check(netip.MustParseAddr("198.51.100.42")); !m.Matched || len(m.Feeds) == 0 {
		t.Fatalf("expected Spamhaus DROP v4 match, got %+v", m)
	}
	// 2. Whitelist ALWAYS overrides Spamhaus / bogons.
	if m := eng.Check(netip.MustParseAddr("198.51.100.7")); m.Matched {
		t.Fatalf("whitelisted admin IP must never match threat intel: %+v", m)
	}
	// 3. Local Docker/LAN subnet ALWAYS overrides FireHOL L1 RFC1918 & bogons.
	if m := eng.Check(netip.MustParseAddr("10.10.1.5")); m.Matched {
		t.Fatalf("local subnet IP must never match FireHOL/bogons: %+v", m)
	}
	// 4. Bogons match ONLY on public NIC (172.16.5.5 matches on public NIC, NOT on private NIC).
	if m := eng.CheckOnInterface(netip.MustParseAddr("172.16.5.5"), true); !m.Matched {
		t.Fatalf("expected bogon match on public NIC, got %+v", m)
	}
	if m := eng.CheckOnInterface(netip.MustParseAddr("172.16.5.5"), false); m.Matched {
		t.Fatalf("bogon must NOT match on non-public interface: %+v", m)
	}
	// 5. Tor exit sets TorExit=true ONLY (never Matched=true on its own; use non-bogon check via private NIC).
	if m := eng.CheckOnInterface(netip.MustParseAddr("198.18.0.55"), false); m.Matched || !m.TorExit {
		t.Fatalf("Tor exit must set TorExit=true without Matched=true: %+v", m)
	}

	// 6. Poisoned HTML-200 FireHOL response is rejected while preserving previous valid cache!
	poisonFireHOL.Store(true)
	if refErr := eng.Refresh(ctx); refErr == nil {
		t.Fatal("expected validation error on poisoned HTML FireHOL response")
	}
	if m := eng.CheckOnInterface(netip.MustParseAddr("192.0.2.99"), false); !m.Matched {
		t.Fatalf("previous valid FireHOL cache was wiped after bad refresh: %+v", m)
	}

	// 7. Offline startup loads cached feeds directly from bbolt without HTTP calls.
	offline := intel.NewEngine(intel.Config{
		Store:        st,
		Whitelist:    wl,
		LocalSubnets: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")},
	})
	loaded, loadErr := offline.LoadCache(ctx)
	if loadErr != nil || loaded != 4 {
		t.Fatalf("LoadCache = (%d, %v), want (4, nil)", loaded, loadErr)
	}
	if m := offline.Check(netip.MustParseAddr("203.0.113.5")); !m.Matched {
		t.Fatalf("offline cached Spamhaus entry missing: %+v", m)
	}
}

func TestAbuseIPDBEnforcesCompletedTCPHandshakeOnly(t *testing.T) {
	t.Parallel()

	var reportedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Key") != "test-api-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if parseErr := r.ParseForm(); parseErr == nil {
			reportedBody = r.Form.Encode()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rep := intel.NewAbuseIPDBReporter("test-api-key", srv.URL, srv.Client())

	// UDP flood MUST be refused (spoofed source IPs).
	err := rep.Report(t.Context(), intel.AbuseReport{
		IP:               netip.MustParseAddr("198.51.100.77"),
		Transport:        protocol.TransportUDP,
		HandshakeAssured: true,
		Categories:       "4",
	})
	if !errors.Is(err, intel.ErrUnverifiedHandshakeRequired) {
		t.Fatalf("UDP report err = %v, want ErrUnverifiedHandshakeRequired", err)
	}

	// Unassured TCP SYN flood MUST be refused.
	err = rep.Report(t.Context(), intel.AbuseReport{
		IP:               netip.MustParseAddr("198.51.100.77"),
		Transport:        protocol.TransportTCP,
		HandshakeAssured: false,
		Categories:       "4",
	})
	if !errors.Is(err, intel.ErrUnverifiedHandshakeRequired) {
		t.Fatalf("unassured TCP report err = %v, want ErrUnverifiedHandshakeRequired", err)
	}

	// Confirmed TCP SSH brute force succeeds.
	err = rep.Report(t.Context(), intel.AbuseReport{
		IP:               netip.MustParseAddr("198.51.100.77"),
		Transport:        protocol.TransportTCP,
		HandshakeAssured: true,
		Categories:       "18,22",
		Comment:          "SSH brute force",
	})
	if err != nil {
		t.Fatalf("confirmed TCP report failed: %v", err)
	}
	if !strings.Contains(reportedBody, "ip=198.51.100.77") {
		t.Fatalf("unexpected AbuseIPDB form body: %q", reportedBody)
	}
}
