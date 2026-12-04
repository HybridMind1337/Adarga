package ringbuf_test

import (
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/hybridmind1337/adarga/internal/kit/ringbuf"
)

func TestRingWrapAroundAndReset(t *testing.T) {
	t.Parallel()

	if _, err := ringbuf.New[int](0); !errors.Is(err, ringbuf.ErrInvalidCapacity) {
		t.Fatalf("got %v, want ErrInvalidCapacity", err)
	}

	r, err := ringbuf.New[int](4)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.Cap() != 4 || r.Len() != 0 || r.Snapshot() != nil {
		t.Fatalf("unexpected initial state: cap=%d len=%d snap=%v", r.Cap(), r.Len(), r.Snapshot())
	}

	for i := 1; i <= 6; i++ {
		r.Push(i)
	}

	want := []int{3, 4, 5, 6}
	if got := r.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if r.Len() != 4 {
		t.Fatalf("got len %d, want 4", r.Len())
	}

	r.Reset()
	if r.Len() != 0 || r.Snapshot() != nil {
		t.Fatalf("expected empty ring after reset")
	}
}

func TestRingConcurrentAccess(t *testing.T) {
	t.Parallel()

	r, err := ringbuf.New[int](32)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(base int) {
			defer wg.Done()
			for i := range 200 {
				r.Push(base*1000 + i)
				_ = r.Snapshot()
			}
		}(g)
	}
	wg.Wait()

	if r.Len() != 32 {
		t.Fatalf("got len %d, want 32", r.Len())
	}
}
