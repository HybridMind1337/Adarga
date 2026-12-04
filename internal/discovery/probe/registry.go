// Package probe provides active protocol probes and a self-registering factory
// registry so Adarga confirms service protocols on the wire rather than guessing
// from port numbers.
//
// Probes run once per newly discovered service under a rate limit and short
// timeout. Loopback traffic originating from Adarga's own probe socket is
// explicitly excluded from port-scan and anomaly detectors.
package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/ratelimit"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const valveReadBufferBytes = 4096

// Result describes the outcome of actively probing a listening socket.
type Result struct {
	Protocol   protocol.ID       `json:"protocol"`
	Confirmed  bool              `json:"confirmed"`
	Banner     string            `json:"banner,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Probe actively verifies whether a listening endpoint speaks a specific protocol.
type Probe interface {
	Protocol() protocol.ID
	Transport() protocol.Transport
	Probe(ctx context.Context, addr netip.AddrPort) (Result, error)
}

// Deps supplies shared dependencies injected into registered probe factories.
type Deps struct {
	Timeout    time.Duration
	RatePerSec float64
	Burst      int
}

// Factory constructs a stateless Probe instance with injected dependencies.
type Factory func(deps Deps) Probe

var (
	factoriesMu sync.RWMutex
	factories   []Factory
)

// Register adds a stateless probe factory to the package registry.
// Probe files call Register from init() so adding a protocol requires only one new file.
func Register(f Factory) {
	if f == nil {
		return
	}

	factoriesMu.Lock()
	defer factoriesMu.Unlock()

	factories = append(factories, f)
}

// Registry executes registered probes matching a service's L4 transport under
// a bounded rate limit.
type Registry struct {
	probes  []Probe
	timeout time.Duration
	limiter *ratelimit.Limiter
}

// NewRegistry instantiates all registered probes using deps.
func NewRegistry(deps Deps) *Registry {
	timeout := deps.Timeout
	if timeout <= 0 {
		timeout = defaults.ProbeTimeout
	}
	deps.Timeout = timeout

	ratePerSec := deps.RatePerSec
	if ratePerSec <= 0 {
		ratePerSec = defaults.ProbeRateLimitPerSec
	}
	burst := deps.Burst
	if burst <= 0 {
		burst = defaults.ProbeRateBurst
	}
	lim, err := ratelimit.New(ratePerSec, burst)
	if err != nil {
		lim = nil
	}

	factoriesMu.RLock()
	snapshot := make([]Factory, len(factories))
	copy(snapshot, factories)
	factoriesMu.RUnlock()

	probes := make([]Probe, 0, len(snapshot))
	for _, f := range snapshot {
		if p := f(deps); p != nil {
			probes = append(probes, p)
		}
	}

	return &Registry{
		probes:  probes,
		timeout: timeout,
		limiter: lim,
	}
}

// ProbeAddr runs every registered probe matching transport against addr until one
// confirms the protocol. Unmatched endpoints return ProtocolUnknown with Confirmed=false.
func (r *Registry) ProbeAddr(ctx context.Context, addr netip.AddrPort, transport protocol.Transport) (Result, error) {
	for _, p := range r.probes {
		if p.Transport() != transport {
			continue
		}
		if r.limiter != nil {
			if err := r.limiter.Wait(ctx); err != nil {
				return Result{}, fmt.Errorf("probe rate limit wait: %w", err)
			}
		}

		pCtx, cancel := context.WithTimeout(ctx, r.timeout)
		res, err := p.Probe(pCtx, addr)
		cancel()

		if err == nil && res.Confirmed {
			return res, nil
		}
	}

	return Result{Protocol: protocol.ProtocolUnknown, Confirmed: false}, nil
}

// queryValveUDP executes a GoldSrc/Source A2S_INFO UDP exchange including the
// S2C_CHALLENGE ('A') retry step shared by both GoldSrc and Source probes.
func queryValveUDP(ctx context.Context, addr netip.AddrPort, timeout time.Duration) (protocol.ValveServerInfo, error) {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", addr.String())
	if err != nil {
		return protocol.ValveServerInfo{}, fmt.Errorf("dial udp %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(timeout)
	}
	if setErr := conn.SetDeadline(deadline); setErr != nil {
		return protocol.ValveServerInfo{}, fmt.Errorf("set udp deadline: %w", setErr)
	}

	payload, err := exchangeUDP(conn, protocol.BuildA2SInfoRequest(nil))
	if err != nil {
		return protocol.ValveServerInfo{}, err
	}

	if challenge, isChallenge := protocol.ParseValveChallenge(payload); isChallenge {
		payload, err = exchangeUDP(conn, protocol.BuildA2SInfoRequest(challenge))
		if err != nil {
			return protocol.ValveServerInfo{}, err
		}
	}

	info, err := protocol.ParseValveInfo(payload)
	if err != nil {
		return protocol.ValveServerInfo{}, fmt.Errorf("parse a2s_info: %w", err)
	}

	return info, nil
}

func exchangeUDP(conn net.Conn, req []byte) ([]byte, error) {
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("write udp probe: %w", err)
	}

	buf := make([]byte, valveReadBufferBytes)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read udp probe response: %w", err)
	}

	return buf[:n], nil
}

func valveResult(info protocol.ValveServerInfo) Result {
	return Result{
		Protocol:  info.Protocol,
		Confirmed: true,
		Banner:    info.Name,
		Attributes: map[string]string{
			"server_name": info.Name,
			"map":         info.Map,
			"game_dir":    info.Folder,
			"game":        info.Game,
			"players":     strconv.Itoa(int(info.Players)),
			"max_players": strconv.Itoa(int(info.MaxPlayers)),
		},
	}
}

type valveProbe struct {
	target  protocol.ID
	timeout time.Duration
}

func newValveProbe(target protocol.ID, timeout time.Duration) Probe {
	return &valveProbe{target: target, timeout: timeout}
}

func (p *valveProbe) Protocol() protocol.ID { return p.target }

func (p *valveProbe) Transport() protocol.Transport { return protocol.TransportUDP }

func (p *valveProbe) Probe(ctx context.Context, addr netip.AddrPort) (Result, error) {
	info, err := queryValveUDP(ctx, addr, p.timeout)
	if err != nil {
		return Result{}, err
	}
	if info.Protocol != p.target {
		return Result{Protocol: protocol.ProtocolUnknown, Confirmed: false}, nil
	}

	return valveResult(info), nil
}
