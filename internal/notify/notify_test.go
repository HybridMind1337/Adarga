package notify_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/incident"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/store"
)

type recordingNotifier struct {
	mu      sync.Mutex
	sent    []notify.Event
	failErr error
}

func (r *recordingNotifier) Name() string { return "recording" }

func (r *recordingNotifier) Send(_ context.Context, ev notify.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failErr != nil {
		return r.failErr
	}
	r.sent = append(r.sent, ev)
	return nil
}

func (r *recordingNotifier) Test(_ context.Context, _ notify.Channel) error { return nil }

func (r *recordingNotifier) setFail(err error) {
	r.mu.Lock()
	r.failErr = err
	r.mu.Unlock()
}

func (r *recordingNotifier) events() []notify.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]notify.Event, len(r.sent))
	copy(out, r.sent)
	return out
}

func TestBanAggregationAndDeduplication(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	agg := notify.NewAggregator(notify.HostMeta{Hostname: "vps-01", HostIP: "203.0.113.10"}, 10*time.Second, 60*time.Second, 100)

	// 150 bans within the same window: first 100 flush automatically, remaining 50 flush on FlushBans.
	var summaries []notify.Event
	for i := range 150 {
		if ev, ok := agg.AddBan(notify.BanNotice{
			Target:   fmt.Sprintf("198.51.100.%d/32", (i%250)+1),
			Category: "ssh_brute",
			At:       t0.Add(time.Duration(i) * time.Millisecond),
		}); ok {
			summaries = append(summaries, ev)
		}
	}
	if len(summaries) != 1 || !strings.Contains(summaries[0].Title, "100 bans") {
		t.Fatalf("expected 1 auto-flushed summary for 100 bans, got %+v", summaries)
	}

	if ev, ok := agg.FlushBans(t0.Add(11*time.Second), false); !ok || !strings.Contains(ev.Title, "50 bans") {
		t.Fatalf("expected window flush for remaining 50 bans, got (%+v, %v)", ev, ok)
	}

	// Dedupe suppresses duplicate non-open/closed events within window and reports suppressed count after expiry.
	ev := notify.Event{ID: "u1", Channel: notify.ChannelWarning, Kind: notify.EventIncidentUpdate, DedupeKey: "inc:1:update"}
	if ok, _ := agg.AllowEvent(ev, t0); !ok {
		t.Fatal("first event must be allowed")
	}
	if ok, sup := agg.AllowEvent(ev, t0.Add(10*time.Second)); ok || sup != 1 {
		t.Fatalf("duplicate inside window = (%v, %d), want (false, 1)", ok, sup)
	}
	if ok, sup := agg.AllowEvent(ev, t0.Add(65*time.Second)); !ok || sup != 1 {
		t.Fatalf("event after dedupe window = (%v, %d), want (true, 1)", ok, sup)
	}
}

func TestDispatcherPriorityAndCriticalPersistenceAcrossRestart(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "adarga.db")
	st, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	clk := clock.NewReal()
	rec := &recordingNotifier{}
	disp := notify.NewDispatcher(notify.DispatcherOptions{
		Notifier: rec,
		Store:    st,
		Clock:    clk,
	})

	// Enqueue Info, Warning, then Critical -> Critical MUST be delivered first, then Warning, then Info.
	for _, ev := range []notify.Event{
		{ID: "info-1", Channel: notify.ChannelInfo, Kind: notify.EventStartup, Title: "info"},
		{ID: "warn-1", Channel: notify.ChannelWarning, Kind: notify.EventKernelWarning, Title: "warn"},
		{ID: "crit-1", Channel: notify.ChannelCritical, Kind: notify.EventIncidentOpen, Title: "crit"},
	} {
		if submitErr := disp.Submit(ctx, ev); submitErr != nil {
			t.Fatalf("submit %s: %v", ev.ID, submitErr)
		}
	}

	for range 3 {
		if _, delivErr := disp.DeliverNext(ctx); delivErr != nil {
			t.Fatalf("DeliverNext: %v", delivErr)
		}
	}
	got := rec.events()
	if len(got) != 3 || got[0].ID != "crit-1" || got[1].ID != "warn-1" || got[2].ID != "info-1" {
		t.Fatalf("priority order = %+v, want [crit-1 warn-1 info-1]", got)
	}

	// Simulate Discord outage while a Critical alert is submitted, then restart daemon!
	rec.setFail(errors.New("discord unreachable"))
	if submitErr := disp.Submit(ctx, notify.Event{
		ID:      "crit-survive-crash",
		Channel: notify.ChannelCritical,
		Kind:    notify.EventIncidentOpen,
		Title:   "Host under attack",
	}); submitErr != nil {
		t.Fatalf("submit critical during outage: %v", submitErr)
	}
	if _, delivErr := disp.DeliverNext(ctx); delivErr == nil {
		t.Fatal("expected delivery error while Discord is unreachable")
	}
	if closeErr := st.Close(); closeErr != nil {
		t.Fatalf("close store before restart: %v", closeErr)
	}

	// Re-open store in a brand-new Dispatcher and verify the persisted Critical event replays!
	st2, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() {
		if closeErr := st2.Close(); closeErr != nil {
			t.Errorf("close reopened store: %v", closeErr)
		}
	}()

	rec2 := &recordingNotifier{}
	disp2 := notify.NewDispatcher(notify.DispatcherOptions{
		Notifier: rec2,
		Store:    st2,
		Clock:    clk,
	})
	loaded, err := disp2.LoadPending(ctx)
	if err != nil || loaded != 1 {
		t.Fatalf("LoadPending = (%d, %v), want (1, nil)", loaded, err)
	}
	if _, delivErr := disp2.DeliverNext(ctx); delivErr != nil {
		t.Fatalf("replay DeliverNext: %v", delivErr)
	}
	replayed := rec2.events()
	if len(replayed) != 1 || replayed[0].ID != "crit-survive-crash" {
		t.Fatalf("replayed events = %+v, want [crit-survive-crash]", replayed)
	}
}

func TestBuildersAndRespondAlertAdapter(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	meta := notify.HostMeta{Hostname: "game-vps", HostIP: "203.0.113.10"}

	inc := incident.New("inc-42", detect.Finding{
		Detector:  "net_udp",
		Category:  detect.CategoryUDPFlood,
		Severity:  detect.SeverityCritical,
		ServiceID: "udp:27015",
		DstPort:   27015,
		Transport: protocol.TransportUDP,
		Direction: protocol.DirectionIngress,
		Evidence:  detect.Evidence{Summary: "UDP flood"},
	}, now, defaults.MaxTimelineEntries)
	inc.Stats.PeakPPS = 120000
	inc.Stats.PeakBPS = 850_000_000
	inc.Stats.BlockedCount = 42
	inc.Stats.Signatures = []string{"xdp-sig-1"}

	ev := notify.BuildIncidentEvent(meta, inc, notify.EventIncidentOpen, "XDP filter installed", []notify.SourceDetail{
		{Addr: "198.51.100.7", ASN: 64500, ASOrg: "ExampleNet"},
	}, now.Add(30*time.Second))
	if ev.Channel != notify.ChannelCritical || len(ev.Fields) < 7 {
		t.Fatalf("unexpected incident event: %+v", ev)
	}

	discEv := notify.BuildDiscoverySummaryEvent(meta, discovery.Inventory{
		System:            discovery.SystemInfo{Distro: "ubuntu", DistroVersion: "24.04", KernelRelease: "6.8.0"},
		Firewall:          discovery.FirewallInfo{Recommended: discovery.FirewallNFTables},
		ActiveAdminIPs:    []discovery.AdminSession{{IP: netip.MustParseAddr("198.51.100.2"), Source: "ssh_parent"}},
		SuggestedAdminIPs: []discovery.AdminSession{{IP: netip.MustParseAddr("198.51.100.9"), Source: "auth_log"}},
	}, now)
	var sawSuggested bool
	for _, f := range discEv.Fields {
		if strings.Contains(f.Name, "Suggested Admin IPs") && strings.Contains(f.Value, "198.51.100.9") {
			sawSuggested = true
		}
	}
	if !sawSuggested {
		t.Fatalf("discovery summary missing SuggestedAdminIPs field: %+v", discEv.Fields)
	}

	dailyEv := notify.BuildDailyReportEvent(meta, notify.DailyReport{
		TotalIncidents: 3, TotalBans: 120, ActiveBans: 4, DroppedPackets: 999999, Uptime: 24 * time.Hour,
	}, now)
	if dailyEv.Kind != notify.EventDailyReport || len(dailyEv.Fields) != 5 {
		t.Fatalf("unexpected daily report event: %+v", dailyEv)
	}

	var adapted []notify.Event
	var sink respond.AlertSink = &notify.RespondAlertAdapter{
		Meta: meta,
		Submit: func(_ context.Context, e notify.Event) error {
			adapted = append(adapted, e)
			return nil
		},
	}
	sink.Notify(t.Context(), respond.Alert{
		Kind:      respond.AlertPanicDisabled,
		Title:     "Panic engaged",
		Summary:   "All rules flushed",
		Timestamp: now,
	})
	if len(adapted) != 1 || adapted[0].Channel != notify.ChannelCritical {
		t.Fatalf("RespondAlertAdapter produced %+v, want 1 critical event", adapted)
	}
}
