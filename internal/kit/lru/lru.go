// Package lru provides a generic, thread-safe, bounded-capacity O(1) LRU cache
// used to enforce hard memory ceilings on all per-IP state across Adarga.
package lru

import (
	"errors"
	"sync"
)

// ErrInvalidCapacity is returned when New is called with capacity <= 0.
var ErrInvalidCapacity = errors.New("lru: capacity must be positive")

type node[K comparable, V any] struct {
	key   K
	value V
	prev  *node[K, V]
	next  *node[K, V]
}

// Store defines the bounded LRU cache contract so callers remain decoupled from
// the underlying locking strategy (single-mutex or sharded implementation).
type Store[K comparable, V any] interface {
	Get(key K) (V, bool)
	Peek(key K) (V, bool)
	Put(key K, value V) bool
	Update(key K, fn func(cur V, exists bool) V) V
	Delete(key K) bool
	Range(fn func(key K, value V) bool)
	Len() int
	Cap() int
	Clear()
}

var _ Store[int, int] = (*Cache[int, int])(nil)

// Cache is a bounded-capacity, mutex-protected O(1) generic LRU map with zero
// interface boxing allocations.
type Cache[K comparable, V any] struct {
	mu       sync.Mutex
	capacity int
	head     *node[K, V]
	tail     *node[K, V]
	index    map[K]*node[K, V]
	onEvict  func(K, V)
}

// New constructs a Cache with a hard upper bound of capacity entries.
// onEvict is optional and called while holding the internal lock when an entry is evicted.
func New[K comparable, V any](capacity int, onEvict func(K, V)) (*Cache[K, V], error) {
	if capacity <= 0 {
		return nil, ErrInvalidCapacity
	}

	return &Cache[K, V]{
		capacity: capacity,
		index:    make(map[K]*node[K, V], capacity),
		onEvict:  onEvict,
	}, nil
}

// Get retrieves key and marks it as most recently used.
func (c *Cache[K, V]) Get(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	n, ok := c.index[key]
	if !ok {
		var zero V
		return zero, false
	}

	c.moveToFront(n)
	return n.value, true
}

// Peek retrieves key without altering its recency position.
func (c *Cache[K, V]) Peek(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	n, ok := c.index[key]
	if !ok {
		var zero V
		return zero, false
	}

	return n.value, true
}

// Put inserts or updates key as most recently used, evicting the least recently
// used entry if capacity is exceeded. Returns true if an eviction occurred.
func (c *Cache[K, V]) Put(key K, value V) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if n, ok := c.index[key]; ok {
		n.value = value
		c.moveToFront(n)
		return false
	}

	evicted := false
	if len(c.index) >= c.capacity {
		c.evictOldestLocked()
		evicted = true
	}

	n := &node[K, V]{key: key, value: value}
	c.pushFront(n)
	c.index[key] = n
	return evicted
}

// Update atomically reads/creates and mutates the entry for key under the cache lock.
// If key does not exist, fn receives the zero value and exists=false.
func (c *Cache[K, V]) Update(key K, fn func(cur V, exists bool) V) V {
	c.mu.Lock()
	defer c.mu.Unlock()

	if n, ok := c.index[key]; ok {
		n.value = fn(n.value, true)
		c.moveToFront(n)
		return n.value
	}

	if len(c.index) >= c.capacity {
		c.evictOldestLocked()
	}

	var zero V
	val := fn(zero, false)
	n := &node[K, V]{key: key, value: val}
	c.pushFront(n)
	c.index[key] = n
	return val
}

// Delete removes key from the cache and reports whether it was present.
func (c *Cache[K, V]) Delete(key K) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	n, ok := c.index[key]
	if !ok {
		return false
	}

	c.unlink(n)
	delete(c.index, key)
	return true
}

// Range iterates entries from most recently used to least recently used until fn returns false.
func (c *Cache[K, V]) Range(fn func(key K, value V) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for n := c.head; n != nil; n = n.next {
		if !fn(n.key, n.value) {
			return
		}
	}
}

// Len returns the number of entries currently stored.
func (c *Cache[K, V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return len(c.index)
}

// Cap returns the maximum capacity of the cache.
func (c *Cache[K, V]) Cap() int {
	return c.capacity
}

// Clear removes all entries without invoking onEvict.
func (c *Cache[K, V]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.head = nil
	c.tail = nil
	clear(c.index)
}

func (c *Cache[K, V]) pushFront(n *node[K, V]) {
	n.prev = nil
	n.next = c.head
	if c.head != nil {
		c.head.prev = n
	} else {
		c.tail = n
	}
	c.head = n
}

func (c *Cache[K, V]) moveToFront(n *node[K, V]) {
	if n == c.head {
		return
	}
	c.unlink(n)
	c.pushFront(n)
}

func (c *Cache[K, V]) unlink(n *node[K, V]) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		c.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		c.tail = n.prev
	}
	n.prev = nil
	n.next = nil
}

func (c *Cache[K, V]) evictOldestLocked() {
	oldest := c.tail
	if oldest == nil {
		return
	}

	c.unlink(oldest)
	delete(c.index, oldest.key)
	if c.onEvict != nil {
		c.onEvict(oldest.key, oldest.value)
	}
}
