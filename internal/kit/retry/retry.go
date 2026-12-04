// Package retry implements context-aware exponential backoff with jitter and
// explicit Retry-After overrides (e.g. for Discord HTTP 429 responses).
package retry

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
)

// Policy controls exponential backoff timing and attempt limits.
type Policy struct {
	MaxAttempts    int
	InitialDelay   time.Duration
	MaxDelay       time.Duration
	JitterFraction float64
	Clock          clock.Clock
}

// DefaultPolicy returns a Policy populated from internal/defaults with the OS clock.
func DefaultPolicy() Policy {
	return Policy{
		MaxAttempts:    defaults.RetryMaxAttempts,
		InitialDelay:   defaults.RetryInitialDelay,
		MaxDelay:       defaults.RetryMaxDelay,
		JitterFraction: defaults.RetryJitterFraction,
		Clock:          clock.NewReal(),
	}
}

type permanentError struct {
	err error
}

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// Permanent wraps err to signal that retrying will not succeed and Do must abort immediately.
func Permanent(err error) error {
	if err == nil {
		return nil
	}

	return &permanentError{err: err}
}

type retryAfterError struct {
	err   error
	delay time.Duration
}

func (e *retryAfterError) Error() string { return e.err.Error() }
func (e *retryAfterError) Unwrap() error { return e.err }

// WithRetryAfter wraps err with an explicit server-requested wait duration (e.g. HTTP 429 Retry-After).
func WithRetryAfter(err error, delay time.Duration) error {
	if err == nil {
		return nil
	}

	return &retryAfterError{err: err, delay: delay}
}

// Do executes fn until it succeeds, returns a Permanent error, exhausts
// MaxAttempts, or ctx is cancelled.
func Do(ctx context.Context, policy Policy, fn func(ctx context.Context, attempt int) error) error {
	p := normalizePolicy(policy)
	var lastErr error

	for attempt := 1; attempt <= p.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("retry aborted before attempt %d: %w", attempt, err)
		}

		err := fn(ctx, attempt)
		if err == nil {
			return nil
		}

		if perm, ok := errors.AsType[*permanentError](err); ok {
			return perm.err
		}

		lastErr = err
		if attempt == p.MaxAttempts {
			break
		}

		delay := computeDelay(p, attempt, err)
		if waitErr := wait(ctx, p.Clock, delay); waitErr != nil {
			return waitErr
		}
	}

	return fmt.Errorf("retry exhausted after %d attempts: %w", p.MaxAttempts, lastErr)
}

func normalizePolicy(p Policy) Policy {
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = defaults.RetryMaxAttempts
	}
	if p.InitialDelay <= 0 {
		p.InitialDelay = defaults.RetryInitialDelay
	}
	if p.MaxDelay <= 0 {
		p.MaxDelay = defaults.RetryMaxDelay
	}
	if p.MaxDelay < p.InitialDelay {
		p.MaxDelay = p.InitialDelay
	}
	if p.JitterFraction < 0 || p.JitterFraction > 1 {
		p.JitterFraction = defaults.RetryJitterFraction
	}
	if p.Clock == nil {
		p.Clock = clock.NewReal()
	}

	return p
}

func computeDelay(p Policy, attempt int, err error) time.Duration {
	if ra, ok := errors.AsType[*retryAfterError](err); ok && ra.delay > 0 {
		return min(ra.delay, p.MaxDelay)
	}

	mult := math.Pow(2, float64(attempt-1))
	base := time.Duration(min(float64(p.InitialDelay)*mult, float64(p.MaxDelay)))
	if p.JitterFraction == 0 {
		return base
	}

	// Symmetric jitter in [-JitterFraction, +JitterFraction].
	spread := (rand.Float64()*2 - 1) * p.JitterFraction //nolint:gosec // Backoff jitter is non-cryptographic.
	jittered := float64(base) * (1 + spread)
	if jittered < 0 {
		return 0
	}

	return min(time.Duration(jittered), p.MaxDelay)
}

func wait(ctx context.Context, clk clock.Clock, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}

	select {
	case <-ctx.Done():
		return fmt.Errorf("retry cancelled during backoff: %w", ctx.Err())
	case <-clk.After(delay):
		return nil
	}
}
