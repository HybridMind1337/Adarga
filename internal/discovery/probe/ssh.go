package probe

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

func init() {
	Register(func(deps Deps) Probe {
		return &sshProbe{timeout: deps.Timeout}
	})
}

type sshProbe struct {
	timeout time.Duration
}

func (p *sshProbe) Protocol() protocol.ID { return protocol.ProtocolSSH }

func (p *sshProbe) Transport() protocol.Transport { return protocol.TransportTCP }

func (p *sshProbe) Probe(ctx context.Context, addr netip.AddrPort) (Result, error) {
	dialer := net.Dialer{Timeout: p.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return Result{}, fmt.Errorf("dial ssh %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(p.timeout)
	}
	if setErr := conn.SetDeadline(deadline); setErr != nil {
		return Result{}, fmt.Errorf("set deadline: %w", setErr)
	}

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return Result{}, fmt.Errorf("read ssh banner: %w", err)
	}

	banner, valid := protocol.ParseSSHBanner(line)
	if !valid {
		return Result{Protocol: protocol.ProtocolUnknown, Confirmed: false}, nil
	}

	return Result{
		Protocol:  protocol.ProtocolSSH,
		Confirmed: true,
		Banner:    banner,
		Attributes: map[string]string{
			"banner": banner,
		},
	}, nil
}
