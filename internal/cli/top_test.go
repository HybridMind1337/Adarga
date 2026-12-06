package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/api"
	"github.com/hybridmind1337/adarga/internal/cli"
	"github.com/hybridmind1337/adarga/internal/config"
)

func TestCLITopOnceAndJoinGroup(t *testing.T) {
	t.Parallel()

	sockPath := filepath.Join(t.TempDir(), "adarga-top.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}

	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/status":
				if encErr := json.NewEncoder(w).Encode(api.StatusSnapshot{
					Version:              "v3.0.0",
					Uptime:               42 * time.Second,
					CaptureMode:          "xdp_native",
					EgressMode:           "tc_ebpf",
					FirewallBackend:      "nftables",
					IngressPPS:           24500,
					IngressBPS:           12_500_000,
					ConntrackUtilization: 0.25,
					BaselineReadinessPct: 88,
					ProtectedPlayers:     42,
					TrustedRegulars:      11,
					OutboundPeers:        7,
					AutoTuneAdjustments:  1,
					WarmupPorts:          []uint16{27015},
				}); encErr != nil {
					t.Errorf("encode status: %v", encErr)
				}
			case "/v1/bans":
				if encErr := json.NewEncoder(w).Encode([]any{}); encErr != nil {
					t.Errorf("encode bans: %v", encErr)
				}
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() {
		if sErr := srv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			t.Errorf("serve mock socket: %v", sErr)
		}
	}()
	defer func() { _ = srv.Close() }()

	var out bytes.Buffer
	root := cli.NewRootCmd(cli.RootOptions{Out: &out, ErrOut: &out})
	root.SetArgs([]string{"top", "--once", "--socket", sockPath})
	if execErr := root.Execute(); execErr != nil {
		t.Fatalf("adarga top --once failed: %v", execErr)
	}
	rendered := out.String()
	for _, want := range []string{"ADARGA LIVE MONITOR (v3.0.0)", "Baseline Maturity 88%", "Player Shield: 42", "Shadow Warm: ports=[27015]"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("top output missing %q:\n%s", want, rendered)
		}
	}

	// Verify adarga join persists --group into config.json.
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	out.Reset()
	root2 := cli.NewRootCmd(cli.RootOptions{Out: &out, ErrOut: &out})
	root2.SetArgs([]string{
		"join",
		"--hub", "https://zeus.example.com",
		"--token", "secret-token",
		"--name", "thor",
		"--group", "BG-Sofia",
		"--no-restart",
		"--config", cfgPath,
	})
	if execErr := root2.Execute(); execErr != nil {
		t.Fatalf("adarga join --group failed: %v", execErr)
	}
	loaded, loadErr := config.Load(cfgPath)
	if loadErr != nil {
		t.Fatalf("config.Load: %v", loadErr)
	}
	if loaded.Fleet.Group != "BG-Sofia" || loaded.Fleet.NodeName != "thor" {
		t.Fatalf("unexpected persisted fleet config: %+v", loaded.Fleet)
	}
}
