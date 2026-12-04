package lru_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/hybridmind1337/adarga/internal/kit/lru"
)

func TestCacheEvictionAndRecency(t *testing.T) {
	t.Parallel()

	if _, err := lru.New[string, int](0, nil); !errors.Is(err, lru.ErrInvalidCapacity) {
		t.Fatalf("got %v, want ErrInvalidCapacity", err)
	}

	var evictedKeys []string
	c, err := lru.New[string, int](3, func(k string, _ int) {
		evictedKeys = append(evictedKeys, k)
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	c.Put("a", 1)
	c.Put("b", 2)
	c.Put("c", 3)

	// Touch "a" so "b" becomes the least recently used.
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Fatalf("Get(a) = (%d, %v), want (1, true)", v, ok)
	}

	// Peek "b" must NOT refresh its recency.
	if v, ok := c.Peek("b"); !ok || v != 2 {
		t.Fatalf("Peek(b) = (%d, %v), want (2, true)", v, ok)
	}

	if evicted := c.Put("d", 4); !evicted {
		t.Fatalf("expected eviction when inserting 4th key")
	}
	if len(evictedKeys) != 1 || evictedKeys[0] != "b" {
		t.Fatalf("evicted keys = %v, want [b]", evictedKeys)
	}
	if _, ok := c.Get("b"); ok {
		t.Fatalf("expected b to be evicted")
	}
	if c.Len() != 3 || c.Cap() != 3 {
		t.Fatalf("len=%d cap=%d, want 3/3", c.Len(), c.Cap())
	}
}

func TestCacheUpdateAndMemoryBoundUnderFlood(t *testing.T) {
	t.Parallel()

	const ceiling = 64
	c, err := lru.New[int, int](ceiling, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 500 {
				key := worker*1000 + i
				c.Update(key, func(cur int, exists bool) int {
					if !exists {
						return 1
					}
					return cur + 1
				})
			}
		}(g)
	}
	wg.Wait()

	if c.Len() != ceiling {
		t.Fatalf("len=%d, want bounded ceiling %d", c.Len(), ceiling)
	}
}
