package clock

import (
	"sync"
	"time"
)

// ManualClock is a thread-safe controllable Clock that decouples wall time from
// monotonic time so unit tests can simulate NTP jumps, TTL expiry, and windows.
type ManualClock struct {
	mu     sync.RWMutex
	wall   time.Time
	monoNS uint64
}

// NewManual creates a ManualClock anchored at wall and monoNS.
func NewManual(wall time.Time, monoNS uint64) *ManualClock {
	return &ManualClock{
		wall:   wall.UTC().Round(0),
		monoNS: monoNS,
	}
}

// Now returns the current simulated UTC wall time.
func (m *ManualClock) Now() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.wall
}

// MonotonicNS returns the current simulated CLOCK_MONOTONIC nanoseconds.
func (m *ManualClock) MonotonicNS() (uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.monoNS, nil
}

// Since returns the simulated wall-time duration elapsed since t.
func (m *ManualClock) Since(t time.Time) time.Duration {
	return m.Now().Sub(t.Round(0))
}

// After returns a channel that fires immediately when d <= 0, or after d wall
// duration using a real timer when used in non-blocking tests.
func (m *ManualClock) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- m.Now()
		return ch
	}

	return time.After(d)
}

// Advance moves both wall time and monotonic time forward by d (ignoring d <= 0).
func (m *ManualClock) Advance(d time.Duration) {
	if d <= 0 {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.wall = m.wall.Add(d)
	m.monoNS += nonNegativeDurationNS(d)
}

// JumpWall adjusts only the wall clock (simulating an NTP step) without altering
// monotonic time.
func (m *ManualClock) JumpWall(delta time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.wall = m.wall.Add(delta)
}
