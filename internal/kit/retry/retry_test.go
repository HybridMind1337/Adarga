package retry_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/kit/retry"
)

func TestDoSucceedsAfterTransientFailures(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("transient failure")
	attempts := 0

	policy := retry.Policy{
		MaxAttempts:    4,
		InitialDelay:   time.Millisecond,
		MaxDelay:       5 * time.Millisecond,
		JitterFraction: 0.1,
		Clock:          clock.NewReal(),
	}

	err := retry.Do(context.Background(), policy, func(_ context.Context, attempt int) error {
		attempts = attempt
		if attempt < 3 {
			return sentinel
		}
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
}

func TestDoAbortsOnPermanentError(t *testing.T) {
	t.Parallel()

	fatal := errors.New("bad request")
	calls := 0

	err := retry.Do(context.Background(), retry.Policy{
		MaxAttempts:  5,
		InitialDelay: time.Millisecond,
		MaxDelay:     time.Millisecond,
	}, func(_ context.Context, _ int) error {
		calls++
		return retry.Permanent(fatal)
	})

	if !errors.Is(err, fatal) {
		t.Fatalf("got %v, want %v", err, fatal)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestDoHonorsRetryAfterAndContextCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	rateLimited := errors.New("http 429")
	err := retry.Do(ctx, retry.Policy{
		MaxAttempts:  3,
		InitialDelay: time.Millisecond,
		MaxDelay:     5 * time.Second,
	}, func(_ context.Context, _ int) error {
		return retry.WithRetryAfter(rateLimited, 2*time.Second)
	})

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want DeadlineExceeded", err)
	}
}
