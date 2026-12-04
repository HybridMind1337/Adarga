//go:build !linux && !windows

package store

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func availableDiskBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, fmt.Errorf("statfs %q: %w", dir, err)
	}

	return st.Bavail * uint64(st.Bsize), nil
}
