package probe

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

const maxMinecraftFrameBytes = 1 << 20

func init() {
	Register(func(deps Deps) Probe {
		return &minecraftProbe{timeout: deps.Timeout}
	})
}

type minecraftProbe struct {
	timeout time.Duration
}

func (p *minecraftProbe) Protocol() protocol.ID { return protocol.ProtocolMinecraft }

func (p *minecraftProbe) Transport() protocol.Transport { return protocol.TransportTCP }

func (p *minecraftProbe) Probe(ctx context.Context, addr netip.AddrPort) (Result, error) {
	dialer := net.Dialer{Timeout: p.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return Result{}, fmt.Errorf("dial minecraft %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(p.timeout)
	}
	if setErr := conn.SetDeadline(deadline); setErr != nil {
		return Result{}, fmt.Errorf("set deadline: %w", setErr)
	}

	wire := protocol.BuildMinecraftSLPHandshake(addr.Addr().String(), addr.Port())
	if _, writeErr := conn.Write(wire); writeErr != nil {
		return Result{}, fmt.Errorf("write slp handshake: %w", writeErr)
	}

	rawJSON, err := readMinecraftStatusJSON(conn)
	if err != nil {
		return Result{}, err
	}

	status, err := protocol.ParseMinecraftStatusJSON(rawJSON)
	if err != nil {
		return Result{}, err
	}

	return Result{
		Protocol:  protocol.ProtocolMinecraft,
		Confirmed: true,
		Banner:    status.Version.Name,
		Attributes: map[string]string{
			"version":     status.Version.Name,
			"protocol":    strconv.Itoa(status.Version.Protocol),
			"players":     strconv.Itoa(status.Players.Online),
			"max_players": strconv.Itoa(status.Players.Max),
		},
	}, nil
}

func readMinecraftStatusJSON(conn net.Conn) ([]byte, error) {
	br := bufio.NewReader(conn)

	pktLen, err := protocol.ReadVarInt(br)
	if err != nil || pktLen <= 0 || pktLen > maxMinecraftFrameBytes {
		return nil, protocol.ErrMalformedMinecraftPacket
	}

	pktID, err := protocol.ReadVarInt(br)
	if err != nil || pktID != protocol.MinecraftPacketStatusResp {
		return nil, protocol.ErrMalformedMinecraftPacket
	}

	jsonLen, err := protocol.ReadVarInt(br)
	if err != nil || jsonLen <= 0 || jsonLen > maxMinecraftFrameBytes {
		return nil, protocol.ErrMalformedMinecraftPacket
	}

	buf := make([]byte, jsonLen)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, fmt.Errorf("read minecraft status json: %w", err)
	}

	return buf, nil
}
