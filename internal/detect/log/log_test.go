package log_test

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	detlog "github.com/hybridmind1337/adarga/internal/detect/log"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestTrustedCDNPreventsHeaderSpoofing(t *testing.T) {
	t.Parallel()

	cdn := detlog.NewTrustedCDN()

	// 1. Direct untrusted attacker spoofing X-Forwarded-For MUST resolve to peerIP.
	attacker := netip.MustParseAddr("198.51.100.44")
	got := cdn.ResolveClientIP(attacker, "203.0.113.5")
	if got != attacker {
		t.Fatalf("untrusted peer spoofed XFF: got %s, want %s", got, attacker)
	}

	// 2. Request arriving from official Cloudflare edge IP resolves real client IP (right-to-left).
	cfEdge := netip.MustParseAddr("104.16.12.34")
	gotCF := cdn.ResolveClientIP(cfEdge, "1.2.3.4, 198.51.100.88, 104.16.99.1")
	if gotCF != netip.MustParseAddr("198.51.100.88") {
		t.Fatalf("Cloudflare XFF right-to-left got %s, want 198.51.100.88", gotCF)
	}
}

func TestSSHBruteDetector(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	det := detlog.NewSSHDetector(2222)

	lines := make([]string, 0, defaults.SSHBruteMaxFailures)
	for range defaults.SSHBruteMaxFailures {
		lines = append(lines, "Dec  4 12:00:01 vps sshd[1234]: Failed password for invalid user admin from 198.51.100.77 port 54321 ssh2")
	}
	findings := det.IngestLines(lines, now)
	if len(findings) != 1 || findings[0].Category != detect.CategorySSHBrute || findings[0].DstPort != 2222 {
		t.Fatalf("SSHDetector got %+v, want 1 CategorySSHBrute on port 2222", findings)
	}
	if findings[0].Spoofed || len(findings[0].Sources) != 1 || findings[0].Sources[0] != netip.MustParseAddr("198.51.100.77") {
		t.Fatalf("unexpected SSH finding sources/spoofed: %+v", findings[0])
	}
}

func TestWebBruteL7FloodAndFileTailerRotation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	det := detlog.NewWebDetector(443, detlog.NewTrustedCDN())

	// Traffic through Cloudflare edge (104.16.1.5) carrying real attacker 198.51.100.99.
	lines := make([]string, 0, defaults.WebL7MaxRequestsPerMin)
	for i := range defaults.WebL7MaxRequestsPerMin {
		path := "/index.html"
		status := 200
		if i < defaults.WebBruteMaxFailures {
			path = "/wp-login.php"
			status = 401
		}
		lines = append(lines, fmt.Sprintf(
			`104.16.1.5 - - [04/Dec/2026:12:00:00 +0000] "POST %s HTTP/1.1" %d 123 "-" "BadBot/1.0" "198.51.100.99"`,
			path, status,
		))
	}

	findings := det.IngestLines(lines, now)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (WebBrute + L7Flood), got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if len(f.Sources) != 1 || f.Sources[0] != netip.MustParseAddr("198.51.100.99") {
			t.Fatalf("expected Cloudflare-resolved real client IP 198.51.100.99, got %+v", f.Sources)
		}
	}

	// Verify rotation-safe FileTailer (fromEnd=true skips old content, reads appended lines, handles truncation).
	logPath := filepath.Join(t.TempDir(), "access.log")
	if writeErr := os.WriteFile(logPath, []byte("old-line-before-start\n"), 0o600); writeErr != nil {
		t.Fatalf("write initial log: %v", writeErr)
	}
	tailer := detlog.NewFileTailer(logPath, true)
	initial, err := tailer.ReadNewLines()
	if err != nil || len(initial) != 0 {
		t.Fatalf("fromEnd initial read = (%v, %v), want empty", initial, err)
	}

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, writeErr := f.WriteString("new-line-1\nnew-line-2\n"); writeErr != nil {
		t.Fatalf("append lines: %v", writeErr)
	}
	if closeErr := f.Close(); closeErr != nil {
		t.Fatalf("close appended log: %v", closeErr)
	}

	appended, err := tailer.ReadNewLines()
	if err != nil || len(appended) != 2 || appended[0] != "new-line-1" {
		t.Fatalf("appended read = (%v, %v), want 2 lines", appended, err)
	}

	// Simulate logrotate copytruncate.
	if truncErr := os.WriteFile(logPath, []byte("rotated-line\n"), 0o600); truncErr != nil {
		t.Fatalf("truncate log: %v", truncErr)
	}
	rotated, err := tailer.ReadNewLines()
	if err != nil || len(rotated) != 1 || rotated[0] != "rotated-line" {
		t.Fatalf("rotated read = (%v, %v), want [rotated-line]", rotated, err)
	}
}

func TestWebDistributedL7FloodByURLAndUA(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	det := detlog.NewWebDetector(443, detlog.NewTrustedCDN())

	// 20 distinct IPs each sending 30 requests (well below per-IP threshold 180)
	// against the same endpoint /search (with varying query strings) and same UA.
	const numIPs = 20
	perIP := defaults.WebL7URLMaxRequestsPerMin / numIPs
	lines := make([]string, 0, defaults.WebL7URLMaxRequestsPerMin)
	for ipIdx := range numIPs {
		for reqIdx := range perIP {
			lines = append(lines, fmt.Sprintf(
				`198.51.100.%d - - [04/Dec/2026:12:00:00 +0000] "GET /search?q=%d HTTP/1.1" 200 512 "-" "FloodBot/2.0"`,
				ipIdx+1, reqIdx,
			))
		}
	}

	findings := det.IngestLines(lines, now)
	var sawURL, sawUA bool
	for _, f := range findings {
		if f.Category != detect.CategoryL7Flood {
			continue
		}
		if strings.Contains(f.Evidence.Summary, `targeting URL "/search"`) {
			sawURL = true
		}
		if strings.Contains(f.Evidence.Summary, `targeting User-Agent "FloodBot/2.0"`) {
			sawUA = true
		}
	}
	if !sawURL || !sawUA {
		t.Fatalf("expected distributed L7 URL & UA findings, got sawURL=%v sawUA=%v findings=%+v", sawURL, sawUA, findings)
	}
}

func TestSSHDetectorEvaluateViaInventoryLogs(t *testing.T) {
	t.Parallel()

	authLog := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(authLog, []byte("old-line\n"), 0o600); err != nil {
		t.Fatalf("write auth.log: %v", err)
	}

	var det detect.Detector = detlog.NewSSHDetector(0)
	snap := detect.Snapshot{
		At: time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC),
		Inventory: discovery.Inventory{
			Services: []discovery.ServiceInfo{{Port: 2200, Protocol: protocol.ProtocolSSH}},
			Logs:     []discovery.LogSource{{Path: authLog, Format: discovery.LogFormatSSHAuth}},
		},
	}

	// First tick attaches tailer at EOF (skips historical entries).
	if initial, evalErr := det.Evaluate(t.Context(), snap); evalErr != nil || len(initial) != 0 {
		t.Fatalf("first Evaluate = (%v, %v), want empty", initial, evalErr)
	}

	f, err := os.OpenFile(authLog, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open auth.log: %v", err)
	}
	for range defaults.SSHBruteMaxFailures {
		if _, writeErr := f.WriteString("Dec  4 12:00:05 vps sshd[99]: Invalid user root from 203.0.113.55 port 40000\n"); writeErr != nil {
			t.Fatalf("write auth failure: %v", writeErr)
		}
	}
	if closeErr := f.Close(); closeErr != nil {
		t.Fatalf("close auth.log: %v", closeErr)
	}

	snap.At = snap.At.Add(time.Second)
	findings, err := det.Evaluate(t.Context(), snap)
	if err != nil || len(findings) != 1 || findings[0].DstPort != 2200 {
		t.Fatalf("second Evaluate = (%+v, %v), want 1 finding on discovered port 2200", findings, err)
	}
}

func TestParseJournaldJSONLineAndSSHIngest(t *testing.T) {
	t.Parallel()

	raw := `{"_SYSTEMD_UNIT":"sshd.service","MESSAGE":"Failed password for invalid user root from 198.51.100.66 port 50123 ssh2"}`
	msg, ok := detlog.ParseJournaldJSONLine(raw)
	if !ok || !strings.Contains(msg, "198.51.100.66") {
		t.Fatalf("ParseJournaldJSONLine = (%q, %v), want parsed SSH message", msg, ok)
	}
	if _, badOK := detlog.ParseJournaldJSONLine("not-json"); badOK {
		t.Fatal("expected non-JSON line to return ok=false")
	}

	det := detlog.NewSSHDetector(22)
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	lines := make([]string, 0, defaults.SSHBruteMaxFailures)
	for range defaults.SSHBruteMaxFailures {
		lines = append(lines, msg)
	}
	findings := det.IngestLines(lines, now)
	if len(findings) != 1 || findings[0].Category != detect.CategorySSHBrute {
		t.Fatalf("IngestLines from journald = %+v, want 1 SSHBrute finding", findings)
	}
}
