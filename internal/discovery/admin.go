package discovery

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

const maxAuthLogScanBytes = 2 << 20

// DetectAdminSessions returns:
//   - active: IPs belonging to current live SSH/operator sessions (safe for automatic whitelist)
//   - suggested: historical IPs from auth logs (NEVER auto-whitelisted; shown in Discord for approval)
func DetectAdminSessions(ctx context.Context, authLogPaths []string) (active, suggested []AdminSession) {
	activeSeen := make(map[netip.Addr]struct{})
	addActive := func(addr netip.Addr, source string) {
		addr = netx.NormalizeAddr(addr)
		if !addr.IsValid() || addr.IsLoopback() {
			return
		}
		if _, dup := activeSeen[addr]; dup {
			return
		}
		activeSeen[addr] = struct{}{}
		active = append(active, AdminSession{IP: addr, Source: source})
	}

	for _, envName := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if addr, ok := ParseSSHConnectionEnv(os.Getenv(envName)); ok {
			addActive(addr, "ssh_env")
		}
	}

	// OS-specific active session discovery (survives sudo env_reset via ancestor sshd
	// established TCP sockets, who/utmp, and systemd-logind sessions).
	for _, sess := range detectOSActiveAdminSessions(ctx) {
		addActive(sess.IP, sess.Source)
	}

	// Historical auth logs produce suggestions ONLY (never auto-whitelisted).
	sugSeen := make(map[netip.Addr]struct{})
	for _, p := range authLogPaths {
		raw, err := readTailBytes(p, maxAuthLogScanBytes)
		if err != nil {
			continue
		}
		for _, addr := range ParseAuthLogAcceptedIPs(string(raw)) {
			if _, isActive := activeSeen[addr]; isActive {
				continue
			}
			if _, dup := sugSeen[addr]; dup {
				continue
			}
			sugSeen[addr] = struct{}{}
			suggested = append(suggested, AdminSession{IP: addr, Source: "auth_log"})
		}
	}

	return active, suggested
}

// ParseSSHConnectionEnv parses the client IP from SSH_CONNECTION or SSH_CLIENT
// ("<client_ip> <client_port> <server_ip> <server_port>").
func ParseSSHConnectionEnv(val string) (netip.Addr, bool) {
	fields := strings.Fields(val)
	if len(fields) == 0 {
		return netip.Addr{}, false
	}

	addr, err := netx.ParseAddr(fields[0])
	if err != nil {
		return netip.Addr{}, false
	}

	return addr, true
}

// ParseWhoOutput extracts remote client IPs enclosed in parentheses from `who -u`
// / utmp output (e.g. "root pts/0 2026-12-03 10:00 . 1234 (203.0.113.5)").
func ParseWhoOutput(output string) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	var ips []netip.Addr

	for line := range strings.SplitSeq(output, "\n") {
		openIdx := strings.LastIndexByte(line, '(')
		closeIdx := strings.LastIndexByte(line, ')')
		if openIdx < 0 || closeIdx <= openIdx+1 {
			continue
		}
		host := strings.TrimSpace(line[openIdx+1 : closeIdx])
		// Strip optional port or zone suffixes if present.
		addr, err := netx.ParseAddr(host)
		if err != nil || addr.IsLoopback() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		ips = append(ips, addr)
	}

	return ips
}

// ParseLoginctlSessions extracts remote host IPs from `loginctl list-sessions --no-legend`
// or `loginctl show-session -p RemoteHost` output lines.
func ParseLoginctlSessions(output string) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	var ips []netip.Addr

	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if val, ok := strings.CutPrefix(trimmed, "RemoteHost="); ok {
			if addr, err := netx.ParseAddr(val); err == nil && !addr.IsLoopback() {
				if _, dup := seen[addr]; !dup {
					seen[addr] = struct{}{}
					ips = append(ips, addr)
				}
			}
			continue
		}
		for field := range strings.FieldsSeq(trimmed) {
			if addr, err := netx.ParseAddr(field); err == nil && !addr.IsLoopback() {
				if _, dup := seen[addr]; !dup {
					seen[addr] = struct{}{}
					ips = append(ips, addr)
				}
			}
		}
	}

	return ips
}

// ParseAuthLogAcceptedIPs extracts unique client IPs from sshd "Accepted ... from <ip>" lines.
func ParseAuthLogAcceptedIPs(content string) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	var ips []netip.Addr

	for line := range strings.SplitSeq(content, "\n") {
		if !strings.Contains(line, "Accepted ") || !strings.Contains(line, " from ") {
			continue
		}
		_, after, ok := strings.Cut(line, " from ")
		if !ok {
			continue
		}
		fields := strings.Fields(after)
		if len(fields) == 0 {
			continue
		}
		addr, err := netx.ParseAddr(fields[0])
		if err != nil || addr.IsLoopback() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		ips = append(ips, addr)
	}

	return ips
}

func readTailBytes(p string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	if size > maxBytes {
		if _, seekErr := f.Seek(size-maxBytes, 0); seekErr != nil {
			return nil, seekErr
		}
	}

	buf := make([]byte, min(size, maxBytes))
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return nil, err
	}

	return buf[:n], nil
}
