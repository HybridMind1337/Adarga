package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

const httpReadBufferBytes = 2048

func init() {
	Register(func(deps Deps) Probe {
		return &httpProbe{timeout: deps.Timeout}
	})
}

type httpProbe struct {
	timeout time.Duration
}

func (p *httpProbe) Protocol() protocol.ID { return protocol.ProtocolHTTP }

func (p *httpProbe) Transport() protocol.Transport { return protocol.TransportTCP }

func (p *httpProbe) Probe(ctx context.Context, addr netip.AddrPort) (Result, error) {
	dialer := net.Dialer{Timeout: p.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return Result{}, fmt.Errorf("dial http %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(p.timeout)
	}
	if setErr := conn.SetDeadline(deadline); setErr != nil {
		return Result{}, fmt.Errorf("set deadline: %w", setErr)
	}

	if _, writeErr := conn.Write([]byte(protocol.HTTPProbeRequest)); writeErr != nil {
		return Result{}, fmt.Errorf("write http probe: %w", writeErr)
	}

	buf := make([]byte, httpReadBufferBytes)
	n, readErr := conn.Read(buf)
	if readErr != nil && n == 0 {
		return Result{}, fmt.Errorf("read http response: %w", readErr)
	}

	statusLine, serverHeader, valid := protocol.ParseHTTPResponseHead(string(buf[:n]))
	if !valid {
		return Result{Protocol: protocol.ProtocolUnknown, Confirmed: false}, nil
	}

	attrs := map[string]string{"status": statusLine}
	if serverHeader != "" {
		attrs["server"] = serverHeader
	}

	return Result{
		Protocol:   protocol.ProtocolHTTP,
		Confirmed:  true,
		Banner:     serverHeader,
		Attributes: attrs,
	}, nil
}
