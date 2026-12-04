//go:build linux

package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const recommendedMinConntrack = 65536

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
