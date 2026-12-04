package protocol

import "strings"

// Standard RFC wire prefixes for SSH (RFC 4253) and HTTP/1.x (RFC 9112).
const (
	SSHBannerPrefix  = "SSH-"
	HTTPStatusPrefix = "HTTP/"
	HTTPProbeRequest = "HEAD / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Adarga-Probe\r\nConnection: close\r\n\r\n"
)

// ParseSSHBanner validates an RFC 4253 SSH identification line ("SSH-2.0-...").
func ParseSSHBanner(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, SSHBannerPrefix) {
		return "", false
	}

	// Must have at least "SSH-x.y-software" with two hyphens.
	rest := strings.TrimPrefix(trimmed, SSHBannerPrefix)
	if !strings.Contains(rest, "-") {
		return "", false
	}

	return trimmed, true
}

// ParseHTTPResponseHead validates an HTTP status line and extracts the optional
// Server response header from a HEAD/GET probe response.
func ParseHTTPResponseHead(raw string) (statusLine, serverHeader string, ok bool) {
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 {
		return "", "", false
	}

	first := strings.TrimSpace(lines[0])
	if !strings.HasPrefix(first, HTTPStatusPrefix) {
		return "", "", false
	}

	for _, line := range lines[1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		k, v, hasColon := strings.Cut(trimmed, ":")
		if hasColon && strings.EqualFold(strings.TrimSpace(k), "Server") {
			serverHeader = strings.TrimSpace(v)
			break
		}
	}

	return first, serverHeader, true
}
