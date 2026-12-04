package cli_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/cli"
	"github.com/hybridmind1337/adarga/internal/config"
)

func TestCLIBanUnbanWhitelistPanicAndVersion(t *testing.T) {
	t.Parallel()

	sockPath := filepath.Join(t.TempDir(), "adarga.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}

	var (
		mu    sync.Mutex
		calls []string
	)
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			calls = append(calls, r.Method+" "+r.URL.Path)
			mu.Unlock()

			switch r.Method + " " + r.URL.Path {
			case "GET /v1/bans":
				if encErr := json.NewEncoder(w).Encode([]any{}); encErr != nil {
					t.Errorf("encode bans: %v", encErr)
				}
			case "GET /v1/whitelist":
				if encErr := json.NewEncoder(w).Encode([]any{}); encErr != nil {
					t.Errorf("encode whitelist: %v", encErr)
				}
			case "POST /v1/notify/test":
				if encErr := json.NewEncoder(w).Encode(map[string]any{
					"results": map[string]string{"critical": "ok", "warning": "ok"},
				}); encErr != nil {
					t.Errorf("encode notify test: %v", encErr)
				}
			case "GET /v1/status":
				if encErr := json.NewEncoder(w).Encode(map[string]any{
					"version": "v1.0.0", "firewall_backend": "nftables", "capture_mode": "xdp_native",
				}); encErr != nil {
					t.Errorf("encode status: %v", encErr)
				}
			case "GET /v1/incidents":
				if encErr := json.NewEncoder(w).Encode([]any{}); encErr != nil {
					t.Errorf("encode incidents: %v", encErr)
				}
			case "POST /v1/update":
				if encErr := json.NewEncoder(w).Encode(map[string]string{"status": "already up to date"}); encErr != nil {
					t.Errorf("encode update: %v", encErr)
				}
			default:
				w.WriteHeader(http.StatusOK)
			}
		}),
	}
	go func() {
		_ = srv.Serve(ln) //nolint:errcheck // Returns http.ErrServerClosed on shutdown.
	}()
	t.Cleanup(func() { _ = srv.Close() })

	client := cli.NewSocketClient(sockPath)

	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := cli.NewRootCmd(cli.RootOptions{Client: client, Out: &out, ErrOut: &out})
		cmd.SetArgs(args)
		if execErr := cmd.Execute(); execErr != nil {
			t.Fatalf("adarga %v failed: %v", args, execErr)
		}
		return out.String()
	}

	if got := run("version"); !strings.Contains(got, "adarga ") {
		t.Fatalf("unexpected version output: %q", got)
	}
	if got := run("ban", "198.51.100.42", "--ttl", "10m", "--direction", "egress", "--reason", "smtp spam"); !strings.Contains(got, "banned 198.51.100.42/32") {
		t.Fatalf("unexpected ban output: %q", got)
	}
	if got := run("bans"); !strings.Contains(got, "no active bans") {
		t.Fatalf("unexpected bans output: %q", got)
	}
	if got := run("unban", "198.51.100.42"); !strings.Contains(got, "unbanned 198.51.100.42/32") {
		t.Fatalf("unexpected unban output: %q", got)
	}
	if got := run("whitelist", "add", "203.0.113.7/32", "--reason", "office"); !strings.Contains(got, "whitelisted 203.0.113.7/32") {
		t.Fatalf("unexpected whitelist add output: %q", got)
	}
	if got := run("whitelist", "list"); !strings.Contains(got, "whitelist is empty") {
		t.Fatalf("unexpected whitelist list output: %q", got)
	}
	if got := run("whitelist", "remove", "203.0.113.7/32", "--confirm-admin"); !strings.Contains(got, "removed 203.0.113.7/32") {
		t.Fatalf("unexpected whitelist remove output: %q", got)
	}
	if got := run("panic"); !strings.Contains(got, "panic complete") {
		t.Fatalf("unexpected panic output: %q", got)
	}
	if got := run("resume"); !strings.Contains(got, "resume complete") {
		t.Fatalf("unexpected resume output: %q", got)
	}
	if got := run("notify", "test", "--channel", "all"); !strings.Contains(got, "channel critical") {
		t.Fatalf("unexpected notify test output: %q", got)
	}
	if got := run("status"); !strings.Contains(got, "firewall=nftables") {
		t.Fatalf("unexpected status output: %q", got)
	}
	if got := run("incidents"); !strings.Contains(got, "no recorded incidents") {
		t.Fatalf("unexpected incidents output: %q", got)
	}
	if got := run("update"); !strings.Contains(got, "already up to date") {
		t.Fatalf("unexpected update output: %q", got)
	}

	mu.Lock()
	gotCalls := append([]string(nil), calls...)
	mu.Unlock()
	if len(gotCalls) != 12 {
		t.Fatalf("expected 12 daemon API calls, got %d: %v", len(gotCalls), gotCalls)
	}
}

func TestCLIJoinAndLeavePreservesExistingConfig(t *testing.T) {
	t.Parallel()

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	initial := `{"discord":{"critical_url":"https://discord.com/api/webhooks/1/test"}}`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}

	var out bytes.Buffer
	cmd := cli.NewRootCmd(cli.RootOptions{Out: &out, ErrOut: &out})
	cmd.SetArgs([]string{
		"join",
		"--hub", "http://10.0.0.1:9478/",
		"--token", "fleet-secret-123",
		"--name", "Odin",
		"--config", cfgPath,
		"--no-restart",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("adarga join failed: %v (out=%s)", err, out.String())
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if loaded.Discord.CriticalURL != "https://discord.com/api/webhooks/1/test" {
		t.Fatalf("expected existing Discord URL to be preserved, got %q", loaded.Discord.CriticalURL)
	}
	if loaded.Fleet.HubURL != "http://10.0.0.1:9478" || loaded.Fleet.NodeName != "Odin" || loaded.Fleet.Token != "fleet-secret-123" || !loaded.Fleet.ShareBans {
		t.Fatalf("unexpected fleet config after join: %+v", loaded.Fleet)
	}

	out.Reset()
	leaveCmd := cli.NewRootCmd(cli.RootOptions{Out: &out, ErrOut: &out})
	leaveCmd.SetArgs([]string{"join", "--leave", "--config", cfgPath, "--no-restart"})
	if leaveErr := leaveCmd.Execute(); leaveErr != nil {
		t.Fatalf("adarga join --leave failed: %v", leaveErr)
	}
	afterLeave, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load after leave: %v", err)
	}
	if afterLeave.Fleet.HubURL != "" || afterLeave.Fleet.Token != "" {
		t.Fatalf("expected fleet config cleared after --leave, got %+v", afterLeave.Fleet)
	}
}
