package log

import (
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

const (
	minAccessGroups = 6

	idxPeerIP    = 1
	idxMethod    = 2
	idxPath      = 3
	idxStatus    = 4
	idxUserAgent = 5
	idxForwarded = 6
)

// Matches Nginx/Apache Combined access logs with optional trailing forwarded IP field.
// Example:
// 104.16.1.5 - - [04/Dec/2026:12:00:00 +0000] "POST /wp-login.php HTTP/1.1" 401 123 "-" "Mozilla/5.0" "198.51.100.77"
var accessLogRE = regexp.MustCompile(
	`^([0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+(\S+)\s+[^"]*"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)"(?:\s+"([^"]*)")?)?`,
)

var sensitiveAuthPaths = []string{
	"/login",
	"/signin",
	"/wp-login.php",
	"/xmlrpc.php",
	"/admin",
	"/auth",
	"/api/auth",
	"/phpmyadmin",
}

type webAccessEvent struct {
	clientIP  netip.Addr
	method    string
	path      string
	status    int
	userAgent string
}

func (d *WebDetector) parseAccessLine(line string) (webAccessEvent, bool) {
	m := accessLogRE.FindStringSubmatch(line)
	if len(m) < minAccessGroups {
		return webAccessEvent{}, false
	}
	peerIP, err := netip.ParseAddr(m[idxPeerIP])
	if err != nil {
		return webAccessEvent{}, false
	}
	status, err := strconv.Atoi(m[idxStatus])
	if err != nil {
		return webAccessEvent{}, false
	}

	forwarded := ""
	if len(m) > idxForwarded {
		forwarded = m[idxForwarded]
	}
	clientIP := d.cdn.ResolveClientIP(netx.NormalizeAddr(peerIP), forwarded)
	if !clientIP.IsValid() {
		return webAccessEvent{}, false
	}

	return webAccessEvent{
		clientIP:  clientIP,
		method:    m[idxMethod],
		path:      normalizeURLPath(m[idxPath]),
		status:    status,
		userAgent: strings.TrimSpace(m[idxUserAgent]),
	}, true
}

func normalizeURLPath(raw string) string {
	path, _, _ := strings.Cut(raw, "?")
	return path
}

func isAuthBruteAttempt(ev webAccessEvent) bool {
	if ev.status == http.StatusUnauthorized ||
		ev.status == http.StatusForbidden ||
		ev.status == http.StatusTooManyRequests {
		return true
	}
	if ev.method != http.MethodPost {
		return false
	}
	lower := strings.ToLower(ev.path)
	for _, p := range sensitiveAuthPaths {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}
