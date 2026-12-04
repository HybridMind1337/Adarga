// Package clock provides an injectable wall and monotonic clock alongside
// explicit conversions to Linux CLOCK_MONOTONIC nanoseconds (bpf_ktime_get_ns).
package clock

import (
	"errors"
	"fmt"
	"math"
	"time"
)

var (
	// ErrInvalidTTL is returned when a non-positive duration is passed to a deadline conversion.
	ErrInvalidTTL = errors.New("clock: ttl must be positive")
	// ErrDeadlineExpired is returned when a target wall timestamp is not in the future.
	ErrDeadlineExpired = errors.New("clock: target deadline is not in the future")
	// ErrClockOverflow is returned when adding a duration would overflow uint64 nanoseconds.
	ErrClockOverflow = errors.New("clock: monotonic deadline overflow")
)

// Clock abstracts system wall time and monotonic nanosecond readings for
// deterministic testing and kernel eBPF timestamp conversions.
type Clock interface {
	Now() time.Time
	MonotonicNS() (uint64, error)
	Since(t time.Time) time.Duration
	After(d time.Duration) <-chan time.Time
}

// RealClock reads the operating system's wall clock and monotonic clock.
type RealClock struct {
	start time.Time
}

// NewReal returns a Clock backed by the OS wall and monotonic clocks.
func NewReal() *RealClock {
	return &RealClock{start: time.Now()}
}

// Now returns the current UTC wall-clock time.
func (c *RealClock) Now() time.Time {
	return time.Now().UTC()
}

// Since returns the elapsed duration since t.
func (c *RealClock) Since(t time.Time) time.Duration {
	return time.Since(t)
}

// After waits for duration d and then sends the current time on the returned channel.
func (c *RealClock) After(d time.Duration) <-chan time.Time {
	return time.After(d)
}

// MonotonicDeadlineNS converts a relative TTL into an absolute CLOCK_MONOTONIC
// nanosecond deadline suitable for XDP/eBPF bpf_ktime_get_ns() comparisons.
func MonotonicDeadlineNS(nowMonoNS uint64, ttl time.Duration) (uint64, error) {
	if ttl <= 0 {
		return 0, fmt.Errorf("%w: %v", ErrInvalidTTL, ttl)
	}

	delta := nonNegativeDurationNS(ttl)
	if math.MaxUint64-nowMonoNS < delta {
		return 0, fmt.Errorf("%w: now=%d delta=%d", ErrClockOverflow, nowMonoNS, delta)
	}

	return nowMonoNS + delta, nil
}

func nonNegativeDurationNS(d time.Duration) uint64 {
	if d <= 0 {
		return 0
	}

	return uint64(d.Nanoseconds()) //nolint:gosec // Guarded by d <= 0 check above.
}

// WallToMonotonicNS converts a future wall-clock target into a CLOCK_MONOTONIC
// nanosecond deadline using explicitly sampled wall and monotonic anchors.
// Stripping Go's embedded monotonic reading (.Round(0)) ensures deterministic
// wall-delta math when targetWall comes from persisted storage or user input.
func WallToMonotonicNS(nowWall time.Time, nowMonoNS uint64, targetWall time.Time) (uint64, error) {
	ttl := targetWall.Round(0).Sub(nowWall.Round(0))
	if ttl <= 0 {
		return 0, fmt.Errorf("%w: target=%s now=%s", ErrDeadlineExpired, targetWall.UTC(), nowWall.UTC())
	}

	return MonotonicDeadlineNS(nowMonoNS, ttl)
}

// DeadlineFromClock computes a CLOCK_MONOTONIC expiry deadline for ttl using clk.
func DeadlineFromClock(clk Clock, ttl time.Duration) (uint64, error) {
	monoNS, err := clk.MonotonicNS()
	if err != nil {
		return 0, fmt.Errorf("read monotonic clock: %w", err)
	}

	return MonotonicDeadlineNS(monoNS, ttl)
}
