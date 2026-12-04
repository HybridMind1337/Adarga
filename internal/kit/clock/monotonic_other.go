//go:build !linux

package clock

import "time"

// MonotonicNS returns monotonic nanoseconds elapsed since RealClock creation
// on non-Linux development hosts. Linux builds use unix.CLOCK_MONOTONIC directly.
func (c *RealClock) MonotonicNS() (uint64, error) {
	return nonNegativeDurationNS(time.Since(c.start)), nil
}
