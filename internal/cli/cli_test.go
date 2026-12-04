package cli_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/cli"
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

	mu.Lock()
	gotCalls := append([]string(nil), calls...)
	mu.Unlock()
	if len(gotCalls) != 8 {
		t.Fatalf("expected 8 daemon API calls, got %d: %v", len(gotCalls), gotCalls)
	}
}
