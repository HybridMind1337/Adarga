package probe_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/discovery/probe"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestRegistryConfirmsAllRegisteredProtocolsOnEphemeralPorts(t *testing.T) {
	t.Parallel()

	reg := probe.NewRegistry(probe.Deps{Timeout: 500 * time.Millisecond})

	t.Run("ssh", func(t *testing.T) {
		t.Parallel()
		addr := startTCPTestResponder(t, func(c net.Conn) {
			if _, err := c.Write([]byte("SSH-2.0-OpenSSH_9.6p1\r\n")); err != nil {
				return
			}
		})
		res, err := reg.ProbeAddr(context.Background(), addr, protocol.TransportTCP)
		if err != nil || !res.Confirmed || res.Protocol != protocol.ProtocolSSH {
			t.Fatalf("got (%+v, %v), want confirmed SSH", res, err)
		}
	})

	t.Run("http", func(t *testing.T) {
		t.Parallel()
		addr := startTCPTestResponder(t, func(c net.Conn) {
			buf := make([]byte, 256)
			if _, err := c.Read(buf); err != nil {
				return
			}
			if _, err := c.Write([]byte("HTTP/1.1 200 OK\r\nServer: nginx/1.26.2\r\nContent-Length: 0\r\n\r\n")); err != nil {
				return
			}
		})
		res, err := reg.ProbeAddr(context.Background(), addr, protocol.TransportTCP)
		if err != nil || !res.Confirmed || res.Protocol != protocol.ProtocolHTTP || res.Banner != "nginx/1.26.2" {
			t.Fatalf("got (%+v, %v), want confirmed HTTP nginx", res, err)
		}
	})

	t.Run("minecraft_slp", func(t *testing.T) {
		t.Parallel()
		addr := startTCPTestResponder(t, func(c net.Conn) {
			buf := make([]byte, 512)
			if _, err := c.Read(buf); err != nil {
				return
			}
			payload := []byte(`{"version":{"name":"Paper 1.21.4","protocol":769},"players":{"max":50,"online":3}}`)
			var body []byte
			body = protocol.AppendVarInt(body, protocol.MinecraftPacketStatusResp)
			body = protocol.AppendVarInt(body, int32(len(payload)))
			body = append(body, payload...)
			var frame []byte
			frame = protocol.AppendVarInt(frame, int32(len(body)))
			frame = append(frame, body...)
			if _, err := c.Write(frame); err != nil {
				return
			}
		})
		res, err := reg.ProbeAddr(context.Background(), addr, protocol.TransportTCP)
		if err != nil || !res.Confirmed || res.Protocol != protocol.ProtocolMinecraft || res.Banner != "Paper 1.21.4" {
			t.Fatalf("got (%+v, %v), want confirmed Minecraft", res, err)
		}
	})

	t.Run("source_with_challenge", func(t *testing.T) {
		t.Parallel()
		challenge := []byte{0xde, 0xad, 0xbe, 0xef}
		addr := startUDPTestResponder(t, func(pc net.PacketConn, remote net.Addr, req []byte) {
			if !bytes.HasSuffix(req, challenge) {
				resp := binary.BigEndian.AppendUint32(nil, protocol.ValveConnectionlessPrefix)
				resp = append(resp, protocol.S2CChallengeHeader)
				resp = append(resp, challenge...)
				if _, err := pc.WriteTo(resp, remote); err != nil {
					return
				}
				return
			}
			resp := binary.BigEndian.AppendUint32(nil, protocol.ValveConnectionlessPrefix)
			resp = append(resp, protocol.S2AInfoSourceHeader, 17)
			resp = append(resp, "Test Source\x00de_mirage\x00csgo\x00CS2\x00"...)
			resp = append(resp, 0xda, 0x02, 5, 20)
			if _, err := pc.WriteTo(resp, remote); err != nil {
				return
			}
		})
		res, err := reg.ProbeAddr(context.Background(), addr, protocol.TransportUDP)
		if err != nil || !res.Confirmed || res.Protocol != protocol.ProtocolSource || res.Attributes["map"] != "de_mirage" {
			t.Fatalf("got (%+v, %v), want confirmed Source", res, err)
		}
	})

	t.Run("goldsrc_legacy", func(t *testing.T) {
		t.Parallel()
		addr := startUDPTestResponder(t, func(pc net.PacketConn, remote net.Addr, _ []byte) {
			resp := binary.BigEndian.AppendUint32(nil, protocol.ValveConnectionlessPrefix)
			resp = append(resp, protocol.S2AInfoGoldSrcHeader)
			resp = append(resp, "127.0.0.1:27015\x00CS 1.6\x00de_dust2\x00cstrike\x00Counter-Strike\x00"...)
			resp = append(resp, 10, 32)
			if _, err := pc.WriteTo(resp, remote); err != nil {
				return
			}
		})
		res, err := reg.ProbeAddr(context.Background(), addr, protocol.TransportUDP)
		if err != nil || !res.Confirmed || res.Protocol != protocol.ProtocolGoldSrc || res.Attributes["game_dir"] != "cstrike" {
			t.Fatalf("got (%+v, %v), want confirmed GoldSrc", res, err)
		}
	})
}

func startTCPTestResponder(t *testing.T, handler func(net.Conn)) netip.AddrPort {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				handler(c)
			}(conn)
		}
	}()

	return netip.MustParseAddrPort(ln.Addr().String())
}

func startUDPTestResponder(t *testing.T, handler func(net.PacketConn, net.Addr, []byte)) netip.AddrPort {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, remote, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			handler(pc, remote, buf[:n])
		}
	}()

	return netip.MustParseAddrPort(pc.LocalAddr().String())
}
