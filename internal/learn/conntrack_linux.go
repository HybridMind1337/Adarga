//go:build linux

package learn

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ti-mo/conntrack"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	// tcpConntrackEstablished matches Linux TCP_CONNTRACK_ESTABLISHED = 3.
	tcpConntrackEstablished = 3
	conntrackCountPath      = "/proc/sys/net/netfilter/nf_conntrack_count"
	conntrackMaxPath        = "/proc/sys/net/netfilter/nf_conntrack_max"
)

// ConntrackStats reports kernel netfilter conntrack table utilization.
type ConntrackStats struct {
	Count uint64
	Max   uint64
	Ratio float64
}

// ReadConntrackStats reads current nf_conntrack_count and nf_conntrack_max.
func ReadConntrackStats() (ConntrackStats, error) {
	count, err := readProcUint64(conntrackCountPath)
	if err != nil {
		return ConntrackStats{}, err
	}
	maxEntries, err := readProcUint64(conntrackMaxPath)
	if err != nil {
		return ConntrackStats{}, err
	}
	var ratio float64
	if maxEntries > 0 {
		ratio = float64(count) / float64(maxEntries)
	}
	return ConntrackStats{Count: count, Max: maxEntries, Ratio: ratio}, nil
}

// ConntrackHandshakeSource queries Linux netfilter conntrack via ti-mo/conntrack
// and feeds ONLY TCP flows that are BOTH ESTABLISHED and IPS_ASSURED into Engine.
type ConntrackHandshakeSource struct {
	engine Engine
	clk    clock.Clock
}

// NewConntrackHandshakeSource constructs a Linux conntrack handshake verifier.
func NewConntrackHandshakeSource(engine Engine, clk clock.Clock) *ConntrackHandshakeSource {
	if clk == nil {
		clk = clock.NewReal()
	}
	return &ConntrackHandshakeSource{engine: engine, clk: clk}
}

// SyncOnce dumps current Linux conntrack flows and records ProofTCPConntrackAssured
// for every established + assured TCP flow. Returns the count of verified flows.
func (c *ConntrackHandshakeSource) SyncOnce(_ context.Context) (int, error) {
	conn, err := conntrack.Dial(nil)
	if err != nil {
		return 0, fmt.Errorf("dial conntrack netlink: %w", err)
	}
	defer func() { _ = conn.Close() }()

	flows, err := conn.Dump(nil)
	if err != nil {
		return 0, fmt.Errorf("dump conntrack table: %w", err)
	}

	now := c.clk.Now().UTC()
	recorded := 0
	for i := range flows {
		if isAssuredEstablishedTCP(&flows[i]) {
			src := flows[i].TupleOrig.IP.SourceAddress
			dstPort := flows[i].TupleOrig.Proto.DestinationPort
			svcID := fmt.Sprintf("tcp:%d", dstPort)
			if c.engine.RecordHandshake(src, svcID, protocol.ProtocolUnknown, now, ProofTCPConntrackAssured) {
				recorded++
			}
		}
	}
	return recorded, nil
}

// Run polls Linux conntrack on defaults.ConntrackPollInterval until ctx is canceled.
func (c *ConntrackHandshakeSource) Run(ctx context.Context) error {
	ticker := time.NewTicker(defaults.ConntrackPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			_, _ = c.SyncOnce(ctx) //nolint:errcheck // Transient netlink poll error retried on next tick.
		}
	}
}

func isAssuredEstablishedTCP(f *conntrack.Flow) bool {
	if f.TupleOrig.Proto.Protocol != protocol.IPProtoTCP {
		return false
	}
	if !f.Status.Assured() {
		return false
	}
	if f.ProtoInfo.TCP == nil || f.ProtoInfo.TCP.State != tcpConntrackEstablished {
		return false
	}
	return f.TupleOrig.IP.SourceAddress.IsValid()
}

func readProcUint64(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", path, err)
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", path, err)
	}
	return v, nil
}
