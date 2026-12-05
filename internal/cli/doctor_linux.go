//go:build linux

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	recommendedMinConntrack = 65536
	sysctlConfPath          = "/etc/sysctl.d/99-adarga.conf"
	sysctlConfPerm          = 0o644
)

const adargaSysctlConfig = `# Managed by adarga doctor --apply-sysctl
# Production kernel tuning for DDoS mitigation, SYNPROXY, and high-tick game servers.
net.netfilter.nf_conntrack_max = 262144
net.netfilter.nf_conntrack_tcp_loose = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_max_syn_backlog = 8192
`

func applyRecommendedSysctl(ctx context.Context, out io.Writer) error {
	if err := os.WriteFile(sysctlConfPath, []byte(adargaSysctlConfig), sysctlConfPerm); err != nil {
		return fmt.Errorf("write %s (run as root): %w", sysctlConfPath, err)
	}
	if _, wErr := fmt.Fprintf(out, "[OK  ] sysctl/write               wrote %s\n", sysctlConfPath); wErr != nil {
		return wErr
	}
	if res, err := exec.CommandContext(ctx, "sysctl", "-p", sysctlConfPath).CombinedOutput(); err != nil {
		return fmt.Errorf("sysctl -p %s failed: %w (%s)", sysctlConfPath, err, strings.TrimSpace(string(res)))
	}
	_, err := fmt.Fprintf(out, "[OK  ] sysctl/apply               applied DDoS & game-server kernel tuning\n")
	return err
}

func platformDoctorChecks() []doctorCheck {
	return []doctorCheck{
		checkConntrackCapacity(),
		checkSysctlEquals("/proc/sys/net/ipv4/tcp_syncookies", "tcp_syncookies", "1", "sysctl -w net.ipv4.tcp_syncookies=1"),
		checkSysctlEquals("/proc/sys/net/netfilter/nf_conntrack_tcp_loose", "nf_conntrack_tcp_loose", "0", "sysctl -w net.netfilter.nf_conntrack_tcp_loose=0 (required for TCP SYNPROXY)"),
		checkSysctlEquals("/proc/sys/net/ipv4/conf/all/rp_filter", "rp_filter", "1", "sysctl -w net.ipv4.conf.all.rp_filter=1 (anti-spoofing)"),
	}
}

func checkConntrackCapacity() doctorCheck {
	maxVal, okMax := readProcInt("/proc/sys/net/netfilter/nf_conntrack_max")
	curVal, _ := readProcInt("/proc/sys/net/netfilter/nf_conntrack_count")
	if !okMax {
		return doctorCheck{
			Name:   "nf_conntrack",
			Status: "WARN",
			Detail: "nf_conntrack sysctl unavailable",
		}
	}
	if maxVal < recommendedMinConntrack {
		return doctorCheck{
			Name:   "nf_conntrack",
			Status: "WARN",
			Detail: fmt.Sprintf("count=%d max=%d (< %d recommended)", curVal, maxVal, recommendedMinConntrack),
			Hint:   "Increase table size: sysctl -w net.netfilter.nf_conntrack_max=262144",
		}
	}
	return doctorCheck{
		Name:   "nf_conntrack",
		Status: "OK",
		Detail: fmt.Sprintf("count=%d max=%d", curVal, maxVal),
	}
}

func checkSysctlEquals(path, name, want, hint string) doctorCheck {
	raw, err := os.ReadFile(path)
	if err != nil {
		return doctorCheck{Name: name, Status: "WARN", Detail: "unavailable"}
	}
	got := strings.TrimSpace(string(raw))
	if got != want {
		return doctorCheck{
			Name:   name,
			Status: "WARN",
			Detail: fmt.Sprintf("current=%s (recommended=%s)", got, want),
			Hint:   hint,
		}
	}
	return doctorCheck{Name: name, Status: "OK", Detail: fmt.Sprintf("value=%s", got)}
}

func readProcInt(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, false
	}
	return n, true
}
