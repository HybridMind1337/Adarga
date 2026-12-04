//go:build linux

package api

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func extractPeerUID(conn net.Conn) (uid uint32, ok bool, err error) {
	uc, isUnix := conn.(*net.UnixConn)
	if !isUnix {
		return 0, false, fmt.Errorf("api: control connection is not a Unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false, fmt.Errorf("api: access raw unix socket: %w", err)
	}

	var scErr error
	if ctrlErr := raw.Control(func(fd uintptr) {
		cred, getsockErr := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if getsockErr != nil {
			scErr = getsockErr
			return
		}
		uid = cred.Uid
	}); ctrlErr != nil {
		return 0, false, fmt.Errorf("api: unix control callback: %w", ctrlErr)
	}
	if scErr != nil {
		return 0, false, fmt.Errorf("api: SO_PEERCRED lookup failed: %w", scErr)
	}
	return uid, true, nil
}
