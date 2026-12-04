//go:build linux

package discovery

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	maxParentWalkDepth = 32
	procStatPPIDOffset = 1 // after ") <state> <ppid>"
)

func detectOSActiveAdminSessions(ctx context.Context) []AdminSession {
	var sessions []AdminSession

	// 1. Walk parent process tree to locate ancestor sshd and inspect its established
	//    TCP remote peer (survives `sudo` env_reset cleanly).
	for _, ip := range detectAncestorSSHDPeers(os.Getpid()) {
		sessions = append(sessions, AdminSession{IP: ip, Source: "sshd_ancestor_socket"})
	}

	// 2. Active utmp sessions via `who`.
	if hasBinary("who") {
		if out, err := exec.CommandContext(ctx, "who", "-u").Output(); err == nil {
			for _, ip := range ParseWhoOutput(string(out)) {
				sessions = append(sessions, AdminSession{IP: ip, Source: "utmp_who"})
			}
		}
	}

	// 3. Active systemd-logind sessions via `loginctl`.
	if hasBinary("loginctl") {
		if out, err := exec.CommandContext(ctx, "loginctl", "list-sessions", "--no-legend").Output(); err == nil {
			for _, ip := range ParseLoginctlSessions(string(out)) {
				sessions = append(sessions, AdminSession{IP: ip, Source: "logind"})
			}
		}
	}

	return sessions
}

func detectAncestorSSHDPeers(startPID int) []netip.Addr {
	sshdPIDs := findAncestorSSHDPIDs(startPID)
	if len(sshdPIDs) == 0 {
		return nil
	}

	inodes := make(map[uint64]struct{})
	for _, pid := range sshdPIDs {
		for _, ino := range readProcessSocketInodes(pid) {
			inodes[ino] = struct{}{}
		}
	}
	if len(inodes) == 0 {
		return nil
	}

	var peers []netip.Addr
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		content := readTrimmedFile(p)
		if content == "" {
			continue
		}
		for _, sock := range ParseProcNetSockets(content, protocol.TransportTCP, false) {
			if sock.StateHex != tcpStateEstablishedHex {
				continue
			}
			if _, ok := inodes[sock.Inode]; ok && sock.RemoteAddr.IsValid() && !sock.RemoteAddr.IsLoopback() {
				peers = append(peers, sock.RemoteAddr)
			}
		}
	}

	return peers
}

func findAncestorSSHDPIDs(pid int) []int {
	var pids []int
	cur := pid
	for range maxParentWalkDepth {
		if cur <= 1 {
			break
		}
		comm := readTrimmedFile(path.Join("/proc", strconv.Itoa(cur), "comm"))
		if strings.HasPrefix(comm, "sshd") {
			pids = append(pids, cur)
		}
		ppid, ok := readParentPID(cur)
		if !ok || ppid == cur {
			break
		}
		cur = ppid
	}

	return pids
}

func readParentPID(pid int) (int, bool) {
	stat := readTrimmedFile(path.Join("/proc", strconv.Itoa(pid), "stat"))
	closeParen := strings.LastIndexByte(stat, ')')
	if closeParen < 0 || closeParen+2 >= len(stat) {
		return 0, false
	}
	fields := strings.Fields(stat[closeParen+2:])
	if len(fields) <= procStatPPIDOffset {
		return 0, false
	}
	ppid, err := strconv.Atoi(fields[procStatPPIDOffset])
	if err != nil || ppid <= 0 {
		return 0, false
	}

	return ppid, true
}

func readProcessSocketInodes(pid int) []uint64 {
	fdDir := path.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}

	var inodes []uint64
	for _, entry := range entries {
		target, linkErr := os.Readlink(path.Join(fdDir, entry.Name()))
		if linkErr != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
			continue
		}
		inodeStr := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
		if ino, parseErr := strconv.ParseUint(inodeStr, 10, 64); parseErr == nil {
			inodes = append(inodes, ino)
		}
	}

	return inodes
}
