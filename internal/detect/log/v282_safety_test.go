package log_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	detlog "github.com/hybridmind1337/adarga/internal/detect/log"
)

func TestWebDistributedL7NeverBansNormalChromeVisitors(t *testing.T) {
	t.Parallel()

	det := detlog.NewWebDetector(443, detlog.NewTrustedCDN())
	now := time.Now().UTC()

	// 120 normal visitors each making 6 requests to "/" in Chrome = 720 req/min
	// (> WebL7URLMaxRequestsPerMin = 600 and > WebL7UAMaxRequestsPerMin = 600).
	// NONE of these normal 6-req/min visitors should ever appear in Finding.Sources!
	lines := make([]string, 0, 720)
	for i := 1; i <= 120; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		for range 6 {
			lines = append(lines, fmt.Sprintf(`%s - - [06/Dec/2026:00:10:00 +0000] "GET / HTTP/2.0" 200 1234 "-" "Mozilla/5.0 Chrome/130.0"`, ip))
		}
	}

	findings := det.IngestLines(lines, now)
	if len(findings) == 0 {
		t.Fatal("expected distributed L7 advisory finding for >600 req/min")
	}
	for _, f := range findings {
		if len(f.Sources) != 0 {
			t.Fatalf("normal 6-req/min Chrome visitors must NEVER be added to ban Sources, got %d sources: %+v", len(f.Sources), f.Sources)
		}
		if !f.Spoofed {
			t.Fatalf("distributed L7 finding without individual abusers should set Spoofed=true (alert/Cloudflare only), got %+v", f)
		}
	}

	// Internal RFC1918 reverse-proxy / container IPs must also be ignored completely.
	privLines := make([]string, 0, 250)
	for range 250 {
		privLines = append(privLines, `172.18.0.5 - - [06/Dec/2026:00:10:01 +0000] "GET /health HTTP/1.1" 200 2 "-" "kube-probe"`)
	}
	privFindings := det.IngestLines(privLines, now.Add(2*time.Minute))
	for _, f := range privFindings {
		for _, src := range f.Sources {
			if src == netip.MustParseAddr("172.18.0.5") {
				t.Fatalf("private RFC1918 IP must never be flagged by WebDetector")
			}
		}
	}
}
