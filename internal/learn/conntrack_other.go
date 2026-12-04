//go:build !linux

package learn

import (
	"context"
	"errors"

	"github.com/hybridmind1337/adarga/internal/kit/clock"
)

// ConntrackStats reports kernel netfilter conntrack table utilization.
type ConntrackStats struct {
	Count uint64
	Max   uint64
	Ratio float64
}

// ReadConntrackStats is only supported on Linux.
func ReadConntrackStats() (ConntrackStats, error) {
	return ConntrackStats{}, errors.New("learn: conntrack is supported on Linux only")
}

// ConntrackHandshakeSource is a no-op stub on non-Linux operating systems.
type ConntrackHandshakeSource struct{}

// NewConntrackHandshakeSource constructs a non-Linux stub.
func NewConntrackHandshakeSource(_ Engine, _ clock.Clock) *ConntrackHandshakeSource {
	return &ConntrackHandshakeSource{}
}

// SyncOnce returns zero on non-Linux hosts.
func (c *ConntrackHandshakeSource) SyncOnce(_ context.Context) (int, error) { return 0, nil }

// Run waits until ctx is canceled on non-Linux hosts.
func (c *ConntrackHandshakeSource) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}
