package clock_test

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/kit/clock"
)

func TestMonotonicDeadlineNS(t *testing.T) {
	t.Parallel()

	t.Run("valid ttl adds exact nanoseconds", func(t *testing.T) {
		t.Parallel()

		nowMono := uint64(1_000_000_000)
		got, err := clock.MonotonicDeadlineNS(nowMono, 10*time.Minute)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		want := nowMono + uint64((10 * time.Minute).Nanoseconds())
		if got != want {
			t.Fatalf("got %d, want %d", got, want)
		}
	})

	t.Run("rejects zero and negative ttl", func(t *testing.T) {
		t.Parallel()

		for _, ttl := range []time.Duration{0, -time.Second, -time.Nanosecond} {
			_, err := clock.MonotonicDeadlineNS(500, ttl)
			if !errors.Is(err, clock.ErrInvalidTTL) {
				t.Fatalf("ttl=%v: got err %v, want ErrInvalidTTL", ttl, err)
			}
		}
	})

	t.Run("rejects uint64 overflow", func(t *testing.T) {
		t.Parallel()

		_, err := clock.MonotonicDeadlineNS(math.MaxUint64-10, time.Second)
		if !errors.Is(err, clock.ErrClockOverflow) {
			t.Fatalf("got err %v, want ErrClockOverflow", err)
		}
	})
}

func TestWallToMonotonicNSAndNTPJump(t *testing.T) {
	t.Parallel()

	baseWall := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	baseMono := uint64(42_000_000_000)
	clk := clock.NewManual(baseWall, baseMono)

	// Convert a 5-minute wall deadline to monotonic nanoseconds.
	targetWall := baseWall.Add(5 * time.Minute)
	monoNow, err := clk.MonotonicNS()
	if err != nil {
		t.Fatalf("unexpected monotonic error: %v", err)
	}

	deadlineMono, err := clock.WallToMonotonicNS(clk.Now(), monoNow, targetWall)
	if err != nil {
		t.Fatalf("unexpected conversion error: %v", err)
	}

	// Simulate an NTP backward jump of 1 hour on wall clock: monotonic expiry must stay unaffected.
	clk.JumpWall(-time.Hour)
	clk.Advance(4 * time.Minute)
	curMono, err := clk.MonotonicNS()
	if err != nil {
		t.Fatalf("unexpected monotonic error: %v", err)
	}
	if curMono >= deadlineMono {
		t.Fatalf("filter expired early after wall jump: cur=%d deadline=%d", curMono, deadlineMono)
	}

	// Advance past the original 5-minute TTL on monotonic time.
	clk.Advance(2 * time.Minute)
	curMono, err = clk.MonotonicNS()
	if err != nil {
		t.Fatalf("unexpected monotonic error: %v", err)
	}
	if curMono <= deadlineMono {
		t.Fatalf("filter should be expired: cur=%d deadline=%d", curMono, deadlineMono)
	}
}

func TestWallToMonotonicNSRejectsPastOrEqual(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for _, target := range []time.Time{now, now.Add(-time.Second)} {
		_, err := clock.WallToMonotonicNS(now, 1000, target)
		if !errors.Is(err, clock.ErrDeadlineExpired) {
			t.Fatalf("target=%s: got %v, want ErrDeadlineExpired", target, err)
		}
	}
}

func TestDeadlineFromClockAndRealClock(t *testing.T) {
	t.Parallel()

	realClk := clock.NewReal()
	first, err := realClk.MonotonicNS()
	if err != nil {
		t.Fatalf("real clock MonotonicNS failed: %v", err)
	}

	deadline, err := clock.DeadlineFromClock(realClk, time.Second)
	if err != nil {
		t.Fatalf("DeadlineFromClock failed: %v", err)
	}
	if deadline < first+uint64(time.Second.Nanoseconds()) {
		t.Fatalf("deadline %d smaller than expected baseline %d", deadline, first)
	}
}
