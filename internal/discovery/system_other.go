//go:build !linux

package discovery

import (
	"context"
	"os"
	"runtime"
)

func detectSystem(_ context.Context) SystemInfo {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}
	return SystemInfo{
		Hostname:       hostname,
		Distro:         runtime.GOOS,
		Virtualization: VirtUnknown,
		XDP:            XDPNone,
		EgressHook:     EgressNone,
		BPFAvailable:   false,
	}
}
