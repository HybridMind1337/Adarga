//go:build linux

package discovery

import (
	"context"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/hybridmind1337/adarga/internal/discovery/probe"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func detectServices(ctx context.Context, procRoot string, reg *probe.Registry, cache map[string]probe.Result) []ServiceInfo {
	if procRoot == "" {
		procRoot = "/proc"
	}

	owners := buildInodeOwnerMap(procRoot)
	raw := readLinuxListeningSockets(procRoot)

	return CollectServices(ctx, raw, owners, reg, cache)
}

func readLinuxListeningSockets(procRoot string) []RawSocket {
	sources := []struct {
		file          string
		transport     protocol.Transport
		tcpOnlyListen bool
	}{
		{file: path.Join(procRoot, "net", "tcp"), transport: protocol.TransportTCP, tcpOnlyListen: true},
		{file: path.Join(procRoot, "net", "tcp6"), transport: protocol.TransportTCP, tcpOnlyListen: true},
		{file: path.Join(procRoot, "net", "udp"), transport: protocol.TransportUDP, tcpOnlyListen: false},
		{file: path.Join(procRoot, "net", "udp6"), transport: protocol.TransportUDP, tcpOnlyListen: false},
	}

	var out []RawSocket
	for _, src := range sources {
		content := readTrimmedFile(src.file)
		if content == "" {
			continue
		}
		out = append(out, ParseProcNetSockets(content, src.transport, src.tcpOnlyListen)...)
	}

	return out
}

func buildInodeOwnerMap(procRoot string) map[uint64]ProcOwner {
	owners := make(map[uint64]ProcOwner)
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return owners
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 0 {
			continue
		}
		comm := readTrimmedFile(path.Join(procRoot, entry.Name(), "comm"))
		fdDir := path.Join(procRoot, entry.Name(), "fd")
		fds, fdErr := os.ReadDir(fdDir)
		if fdErr != nil {
			continue
		}
		for _, fd := range fds {
			target, linkErr := os.Readlink(path.Join(fdDir, fd.Name()))
			if linkErr != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inodeStr := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if inode, parseErr := strconv.ParseUint(inodeStr, 10, 64); parseErr == nil {
				owners[inode] = ProcOwner{PID: pid, Comm: comm}
			}
		}
	}

	return owners
}
