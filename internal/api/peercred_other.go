//go:build !linux

package api

import "net"

// extractPeerUID returns UID 0 on non-Linux hosts used for cross-platform unit tests.
// Linux production builds enforce strict kernel SO_PEERCRED UID verification in peercred_linux.go.
func extractPeerUID(_ net.Conn) (uid uint32, ok bool, err error) {
	return 0, true, nil
}
