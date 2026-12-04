//go:build linux

package clock

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

var errNegativeMonotonic = errors.New("clock: negative kernel monotonic timestamp")

// MonotonicNS reads Linux CLOCK_MONOTONIC in nanoseconds, matching the kernel
// time domain returned by bpf_ktime_get_ns() in XDP/eBPF programs.
func (c *RealClock) MonotonicNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("clock_gettime(CLOCK_MONOTONIC): %w", err)
	}
	if ts.Sec < 0 || ts.Nsec < 0 {
		return 0, fmt.Errorf("%w: sec=%d nsec=%d", errNegativeMonotonic, ts.Sec, ts.Nsec)
	}

	return uint64(ts.Sec)*uint64(time.Second) + uint64(ts.Nsec), nil
}
