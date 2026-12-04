// Package ratelimit provides token-bucket and bounded LRU keyed rate limiters
// built on golang.org/x/time/rate so per-IP limiting cannot exhaust memory.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/time/rate"

	"github.com/hybridmind1337/adarga/internal/kit/lru"
)

var (
	// ErrInvalidRate is returned when a rate limit is <= 0.
	ErrInvalidRate = errors.New("ratelimit: rate must be positive")
	// ErrInvalidBurst is returned when a burst size is <= 0.
	ErrInvalidBurst = errors.New("ratelimit: burst must be positive")
)

// Limiter is a thin, validated wrapper around golang.org/x/time/rate.Limiter.
type Limiter struct {
	inner *rate.Limiter
}

// New constructs a Limiter allowing perSec events per second with the given burst.
func New(perSec float64, burst int) (*Limiter, error) {
	if perSec <= 0 {
		return nil, ErrInvalidRate
	}
	if burst <= 0 {
		return nil, ErrInvalidBurst
	}

	return &Limiter{
		inner: rate.NewLimiter(rate.Limit(perSec), burst),
	}, nil
}

// Allow reports whether one event may happen now.
func (l *Limiter) Allow() bool {
	return l.inner.Allow()
}

// AllowN reports whether n events may happen at time now.
func (l *Limiter) AllowN(now time.Time, n int) bool {
	return l.inner.AllowN(now, n)
}

// Wait blocks until one event is permitted or ctx is cancelled.
func (l *Limiter) Wait(ctx context.Context) error {
	if err := l.inner.Wait(ctx); err != nil {
		return fmt.Errorf("ratelimit wait: %w", err)
	}

	return nil
}

// KeyedLimiter maintains independent token buckets per key inside a bounded LRU
// cache so high-cardinality floods cannot cause unbounded memory growth.
type KeyedLimiter[K comparable] struct {
	perSec rate.Limit
	burst  int
	cache  lru.Store[K, *rate.Limiter]
}

// NewKeyed constructs a bounded per-key rate limiter holding at most maxKeys buckets.
func NewKeyed[K comparable](perSec float64, burst, maxKeys int) (*KeyedLimiter[K], error) {
	if perSec <= 0 {
		return nil, ErrInvalidRate
	}
	if burst <= 0 {
		return nil, ErrInvalidBurst
	}

	cache, err := lru.New[K, *rate.Limiter](maxKeys, nil)
	if err != nil {
		return nil, fmt.Errorf("create keyed limiter cache: %w", err)
	}

	return &KeyedLimiter[K]{
		perSec: rate.Limit(perSec),
		burst:  burst,
		cache:  cache,
	}, nil
}

// Allow reports whether key is permitted one event at the current time.
func (k *KeyedLimiter[K]) Allow(key K) bool {
	return k.AllowAt(key, time.Now())
}

// AllowAt reports whether key is permitted one event at timestamp now.
func (k *KeyedLimiter[K]) AllowAt(key K, now time.Time) bool {
	lim := k.cache.Update(key, func(cur *rate.Limiter, exists bool) *rate.Limiter {
		if exists {
			return cur
		}
		return rate.NewLimiter(k.perSec, k.burst)
	})

	return lim.AllowN(now, 1)
}

// Len returns the number of keys currently tracked in the bounded cache.
func (k *KeyedLimiter[K]) Len() int {
	return k.cache.Len()
}
