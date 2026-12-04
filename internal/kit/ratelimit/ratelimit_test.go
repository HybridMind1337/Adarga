package ratelimit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/kit/ratelimit"
)

func TestLimiterValidationAndAllow(t *testing.T) {
	t.Parallel()

	if _, err := ratelimit.New(0, 1); !errors.Is(err, ratelimit.ErrInvalidRate) {
		t.Fatalf("got %v, want ErrInvalidRate", err)
	}
	if _, err := ratelimit.New(10, 0); !errors.Is(err, ratelimit.ErrInvalidBurst) {
		t.Fatalf("got %v, want ErrInvalidBurst", err)
	}

	lim, err := ratelimit.New(2, 2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	now := time.Now()
	for i := range 2 {
		if !lim.AllowN(now, 1) {
			t.Fatalf("expected burst token %d to succeed", i+1)
		}
	}
	if lim.AllowN(now, 1) {
		t.Fatalf("expected 3rd immediate event to be denied")
	}
	if !lim.AllowN(now.Add(600*time.Millisecond), 1) {
		t.Fatalf("expected token refill after 600ms")
	}
}

func TestLimiterWaitContextCancelled(t *testing.T) {
	t.Parallel()

	lim, err := ratelimit.New(0.1, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = lim.Allow()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	if err := lim.Wait(ctx); err == nil {
		t.Fatalf("expected context deadline error")
	}
}

func TestKeyedLimiterBoundsMemory(t *testing.T) {
	t.Parallel()

	const maxKeys = 16
	kl, err := ratelimit.NewKeyed[int](1, 2, maxKeys)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	now := time.Now()
	for i := range 2 {
		if !kl.AllowAt(1, now) {
			t.Fatalf("expected key 1 burst token %d to succeed", i+1)
		}
	}
	if kl.AllowAt(1, now) {
		t.Fatalf("expected key 1 3rd event to be denied")
	}
	if !kl.AllowAt(2, now) {
		t.Fatalf("expected independent key 2 to succeed")
	}

	// Simulate high-cardinality flood; cache must never exceed maxKeys.
	for i := range 200 {
		_ = kl.AllowAt(i, now)
	}
	if kl.Len() != maxKeys {
		t.Fatalf("len=%d, want %d", kl.Len(), maxKeys)
	}
}
