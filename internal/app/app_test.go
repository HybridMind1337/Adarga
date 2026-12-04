package app_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/app"
	"github.com/hybridmind1337/adarga/internal/config"
	"github.com/hybridmind1337/adarga/internal/discovery"
)

type stubDiscoverer struct {
	inv discovery.Inventory
}

func (s stubDiscoverer) Snapshot(_ context.Context) (discovery.Inventory, error) { return s.inv, nil }

func (s stubDiscoverer) Watch(ctx context.Context, _ chan<- discovery.InventoryDelta) error {
	<-ctx.Done()
	return nil
}

func TestAppLifecycle(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfg := config.Config{
		StorePath:    filepath.Join(tmp, "adarga.db"),
		SocketPath:   filepath.Join(tmp, "adarga.sock"),
		MetricsAddr:  "127.0.0.1:0",
		ForensicsDir: filepath.Join(tmp, "pcaps"),
		ObserveOnly:  true,
	}

	a, err := app.New(t.Context(), app.Options{
		Version: "v1.0.0-test",
		Config:  cfg,
		Discoverer: stubDiscoverer{inv: discovery.Inventory{
			System: discovery.SystemInfo{Hostname: "test-vps"},
			Network: discovery.NetworkInfo{
				HostIPs: []netip.Addr{netip.MustParseAddr("203.0.113.10")},
			},
			ActiveAdminIPs: []discovery.AdminSession{{IP: netip.MustParseAddr("198.51.100.5"), Source: "ssh_parent"}},
		}},
	})
	if err != nil {
		t.Fatalf("app.New failed: %v", err)
	}

	st := a.Status(t.Context())
	if st.Version != "v1.0.0-test" || !st.ObserveOnly {
		t.Fatalf("unexpected status snapshot: %+v", st)
	}

	runCtx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	if runErr := a.Run(runCtx); runErr != nil {
		t.Fatalf("app.Run returned unexpected error on graceful cancel: %v", runErr)
	}
}
