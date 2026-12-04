// Package ringbuf provides a generic, thread-safe, fixed-capacity ring buffer
// suitable for forensic packet windows and bounded event histories.
package ringbuf

import (
	"errors"
	"sync"
)

// ErrInvalidCapacity is returned when New is called with capacity <= 0.
var ErrInvalidCapacity = errors.New("ringbuf: capacity must be positive")

// Ring stores up to capacity items, overwriting the oldest item once full.
type Ring[T any] struct {
	mu    sync.RWMutex
	items []T
	head  int
	count int
}

// New allocates a Ring with the given positive fixed capacity.
func New[T any](capacity int) (*Ring[T], error) {
	if capacity <= 0 {
		return nil, ErrInvalidCapacity
	}

	return &Ring[T]{
		items: make([]T, capacity),
	}, nil
}

// Push appends item to the ring, overwriting the oldest element if full.
func (r *Ring[T]) Push(item T) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.count < len(r.items) {
		idx := (r.head + r.count) % len(r.items)
		r.items[idx] = item
		r.count++
		return
	}

	r.items[r.head] = item
	r.head = (r.head + 1) % len(r.items)
}

// Snapshot returns a copy of all items ordered from oldest to newest.
func (r *Ring[T]) Snapshot() []T {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.count == 0 {
		return nil
	}

	out := make([]T, r.count)
	firstPart := min(len(r.items)-r.head, r.count)
	copy(out, r.items[r.head:r.head+firstPart])
	if firstPart < r.count {
		copy(out[firstPart:], r.items[:r.count-firstPart])
	}

	return out
}

// Len returns the current number of stored items.
func (r *Ring[T]) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.count
}

// Cap returns the fixed capacity of the ring buffer.
func (r *Ring[T]) Cap() int {
	return len(r.items)
}

// Reset clears all items and releases references for garbage collection.
func (r *Ring[T]) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()

	clear(r.items)
	r.head = 0
	r.count = 0
}
