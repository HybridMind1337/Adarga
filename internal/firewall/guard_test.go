package firewall_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

type recordingBackend struct {
	mu      sync.Mutex
	rules   map[string]firewall.Rule
	allowed []netip.Prefix
	flushed int
}

func newRecordingBackend() *recordingBackend {
	return &recordingBackend{rules: make(map[string]firewall.Rule)}
}

func (r *recordingBackend) Name() string                              { return "recording" }
func (r *recordingBackend) Available(_ context.Context) (bool, error) { return true, nil }
func (r *recordingBackend) EnsureBase(_ context.Context) error        { return nil }
func (r *recordingBackend) Close() error                              { return nil }

func (r *recordingBackend) SyncWhitelist(_ context.Context, prefixes []netip.Prefix) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allowed = append(r.allowed[:0], prefixes...)
	return nil
}

func (r *recordingBackend) Apply(_ context.Context, rule firewall.Rule) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rules[rule.ID] = rule
	return nil
}

func (r *recordingBackend) Remove(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.rules, id)
	return nil
}

func (r *recordingBackend) List(_ context.Context) ([]firewall.Rule, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]firewall.Rule, 0, len(r.rules))
	for _, rule := range r.rules {
		out = append(out, rule)
	}
	return out, nil
}

func (r *recordingBackend) Reconcile(_ context.Context, desired []firewall.Rule) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.rules)
	for _, rule := range desired {
		r.rules[rule.ID] = rule
	}
	return nil
}

func (r *recordingBackend) FlushOwned(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.rules)
	r.flushed++
	return nil
}

func TestGuardEnforcesAllSafetyInvariants(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	wl, err := whitelist.New(ctx, nil, nil)
	if err != nil {
		t.Fatalf("whitelist.New: %v", err)
	}
	if seedErr := wl.SeedFromInventory(ctx, discovery.Inventory{
		ActiveAdminIPs: []discovery.AdminSession{
			{IP: netip.MustParseAddr("203.0.113.5"), Source: "sshd_ancestor_socket"},
		},
	}); seedErr != nil {
		t.Fatalf("SeedFromInventory: %v", seedErr)
	}

	rec := newRecordingBackend()
	guard := firewall.NewGuard(rec, wl, []uint16{22, 2222})
	if baseErr := guard.EnsureBase(ctx); baseErr != nil {
		t.Fatalf("EnsureBase: %v", baseErr)
	}
	if len(rec.allowed) == 0 {
		t.Fatal("EnsureBase must sync whitelist entries into kernel allow sets")
	}

	// 1. Whitelisted admin IP and overlapping /24 MUST be rejected.
	for _, raw := range []string{"203.0.113.5/32", "203.0.113.0/24", "127.0.0.1/32"} {
		applyErr := guard.Apply(ctx, firewall.Rule{
			ID:        "wl-test",
			Action:    firewall.ActionDrop,
			Direction: protocol.DirectionIngress,
			Prefix:    netip.MustParsePrefix(raw),
			TTL:       10 * time.Minute,
		})
		if !errors.Is(applyErr, firewall.ErrWhitelistedTarget) {
			t.Fatalf("prefix %s: got %v, want ErrWhitelistedTarget", raw, applyErr)
		}
	}

	// 2. Zero-length /0 drop rule MUST be rejected.
	if broadErr := guard.Apply(ctx, firewall.Rule{
		ID:        "broad-0",
		Action:    firewall.ActionDrop,
		Direction: protocol.DirectionIngress,
		Prefix:    netip.MustParsePrefix("0.0.0.0/0"),
		TTL:       time.Minute,
	}); !errors.Is(broadErr, firewall.ErrBroadRuleForbidden) {
		t.Fatalf("/0 drop got %v, want ErrBroadRuleForbidden", broadErr)
	}

	// 3. Broad rate-limit or synproxy on detected SSH port MUST be rejected.
	if sshErr := guard.Apply(ctx, firewall.Rule{
		ID:        "ssh-lockout",
		Action:    firewall.ActionRateLimit,
		Direction: protocol.DirectionIngress,
		DstPort:   2222,
		Transport: protocol.TransportTCP,
		RatePPS:   10,
		TTL:       5 * time.Minute,
	}); !errors.Is(sshErr, firewall.ErrSSHLockoutRisk) {
		t.Fatalf("broad SSH rule got %v, want ErrSSHLockoutRisk", sshErr)
	}

	// 4. Missing or excessive TTL MUST be rejected (fail-open).
	if zeroTTLErr := guard.Apply(ctx, firewall.Rule{
		ID:        "no-ttl",
		Action:    firewall.ActionDrop,
		Direction: protocol.DirectionIngress,
		Prefix:    netip.MustParsePrefix("198.51.100.44/32"),
		TTL:       0,
	}); !errors.Is(zeroTTLErr, firewall.ErrInvalidTTL) {
		t.Fatalf("TTL=0 got %v, want ErrInvalidTTL", zeroTTLErr)
	}
	if longTTLErr := guard.Apply(ctx, firewall.Rule{
		ID:        "long-ttl",
		Action:    firewall.ActionDrop,
		Direction: protocol.DirectionIngress,
		Prefix:    netip.MustParsePrefix("198.51.100.44/32"),
		TTL:       defaults.MaxRuleTTL + time.Second,
	}); !errors.Is(longTTLErr, firewall.ErrTTLTooLong) {
		t.Fatalf("TTL>max got %v, want ErrTTLTooLong", longTTLErr)
	}

	// 5. Legitimate attacker ban (ingress AND egress) succeeds and FlushOwned clears it.
	for _, dir := range []protocol.Direction{protocol.DirectionIngress, protocol.DirectionEgress} {
		if banErr := guard.Apply(ctx, firewall.Rule{
			ID:        "ban-" + dir.String(),
			Action:    firewall.ActionDrop,
			Direction: dir,
			Prefix:    netip.MustParsePrefix("198.51.100.77/32"),
			TTL:       15 * time.Minute,
		}); banErr != nil {
			t.Fatalf("valid %s ban failed: %v", dir, banErr)
		}
	}

	listed, listErr := guard.List(ctx)
	if listErr != nil || len(listed) != 2 {
		t.Fatalf("List = (%d, %v), want 2", len(listed), listErr)
	}
	if flushErr := guard.FlushOwned(ctx); flushErr != nil {
		t.Fatalf("FlushOwned failed: %v", flushErr)
	}
	listedAfter, listAfterErr := guard.List(ctx)
	if listAfterErr != nil || len(listedAfter) != 0 || rec.flushed != 1 {
		t.Fatalf("FlushOwned did not clear rules: len=%d err=%v flushed=%d", len(listedAfter), listAfterErr, rec.flushed)
	}
}

func TestGuardObserveOnlyWithoutAdminNeverRefusesStartup(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	wl, err := whitelist.New(ctx, nil, nil)
	if err != nil {
		t.Fatalf("whitelist.New: %v", err)
	}

	rec := newRecordingBackend()
	guard := firewall.NewGuard(rec, wl, []uint16{22})
	if baseErr := guard.EnsureBase(ctx); baseErr != nil {
		t.Fatalf("EnsureBase without admin must not fail startup, got: %v", baseErr)
	}
	if !guard.ObserveOnly() || guard.StartupWarning() == "" {
		t.Fatalf("expected ObserveOnly=true and non-empty warning, got observe=%t warn=%q",
			guard.ObserveOnly(), guard.StartupWarning())
	}

	// Applying a rule in ObserveOnly validates invariants but does not mutate backend.
	if applyErr := guard.Apply(ctx, firewall.Rule{
		ID:        "obs-1",
		Action:    firewall.ActionDrop,
		Direction: protocol.DirectionIngress,
		Prefix:    netip.MustParsePrefix("198.51.100.77/32"),
		TTL:       10 * time.Minute,
	}); applyErr != nil {
		t.Fatalf("Apply in observe-only returned error: %v", applyErr)
	}
	if len(rec.rules) != 0 {
		t.Fatalf("ObserveOnly must not install backend rules, got %d", len(rec.rules))
	}
}
