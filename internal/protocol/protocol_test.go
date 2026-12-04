package protocol_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestTypedEnumsTextRoundTrip(t *testing.T) {
	t.Parallel()

	for _, id := range []protocol.ID{
		protocol.ProtocolUnknown,
		protocol.ProtocolGoldSrc,
		protocol.ProtocolSource,
		protocol.ProtocolMinecraft,
		protocol.ProtocolHTTP,
		protocol.ProtocolHTTPS,
		protocol.ProtocolSSH,
		protocol.ProtocolSMTP,
	} {
		raw, err := id.MarshalText()
		if err != nil {
			t.Fatalf("MarshalText(%v) failed: %v", id, err)
		}
		var decoded protocol.ID
		if err := decoded.UnmarshalText(raw); err != nil || decoded != id {
			t.Fatalf("UnmarshalText(%q) = (%v, %v), want %v", raw, decoded, err, id)
		}
	}

	for _, tr := range []protocol.Transport{protocol.TransportAny, protocol.TransportTCP, protocol.TransportUDP, protocol.TransportICMP} {
		raw, err := tr.MarshalText()
		if err != nil {
			t.Fatalf("MarshalText(%v) failed: %v", tr, err)
		}
		var decoded protocol.Transport
		if err := decoded.UnmarshalText(raw); err != nil || decoded != tr {
			t.Fatalf("transport round-trip failed for %v", tr)
		}
	}

	for _, dir := range []protocol.Direction{protocol.DirectionIngress, protocol.DirectionEgress} {
		raw, err := dir.MarshalText()
		if err != nil {
			t.Fatalf("MarshalText(%v) failed: %v", dir, err)
		}
		var decoded protocol.Direction
		if err := decoded.UnmarshalText(raw); err != nil || decoded != dir {
			t.Fatalf("direction round-trip failed for %v", dir)
		}
	}
}

func TestValveProtocolBuildersAndParsers(t *testing.T) {
	t.Parallel()

	req := protocol.BuildA2SInfoRequest(nil)
	if !protocol.HasValveConnectionlessHeader(req) || req[4] != protocol.A2SInfoRequestHeader {
		t.Fatalf("unexpected A2S_INFO request: %x", req)
	}

	challengePkt := binary.BigEndian.AppendUint32(nil, protocol.ValveConnectionlessPrefix)
	challengePkt = append(challengePkt, protocol.S2CChallengeHeader, 0x11, 0x22, 0x33, 0x44)
	tok, ok := protocol.ParseValveChallenge(challengePkt)
	if !ok || !bytes.Equal(tok, []byte{0x11, 0x22, 0x33, 0x44}) {
		t.Fatalf("ParseValveChallenge = (%x, %v)", tok, ok)
	}

	// Synthetic Source ('I') response.
	srcPkt := binary.BigEndian.AppendUint32(nil, protocol.ValveConnectionlessPrefix)
	srcPkt = append(srcPkt, protocol.S2AInfoSourceHeader, 17)
	srcPkt = append(srcPkt, "Adarga Test CS2\x00de_dust2\x00csgo\x00Counter-Strike 2\x00"...)
	srcPkt = append(srcPkt, 0xda, 0x02, 12, 32)
	info, err := protocol.ParseValveInfo(srcPkt)
	if err != nil {
		t.Fatalf("ParseValveInfo(Source) failed: %v", err)
	}
	if info.Protocol != protocol.ProtocolSource || info.Name != "Adarga Test CS2" || info.Map != "de_dust2" || info.Players != 12 || info.MaxPlayers != 32 {
		t.Fatalf("unexpected Source info: %+v", info)
	}

	// Synthetic GoldSrc ('m') response.
	gsPkt := binary.BigEndian.AppendUint32(nil, protocol.ValveConnectionlessPrefix)
	gsPkt = append(gsPkt, protocol.S2AInfoGoldSrcHeader)
	gsPkt = append(gsPkt, "127.0.0.1:27015\x00CS 1.6 Classic\x00de_inferno\x00cstrike\x00Counter-Strike\x00"...)
	gsPkt = append(gsPkt, 8, 24)
	gsInfo, err := protocol.ParseValveInfo(gsPkt)
	if err != nil {
		t.Fatalf("ParseValveInfo(GoldSrc) failed: %v", err)
	}
	if gsInfo.Protocol != protocol.ProtocolGoldSrc || gsInfo.Folder != "cstrike" || gsInfo.MaxPlayers != 24 {
		t.Fatalf("unexpected GoldSrc info: %+v", gsInfo)
	}
}

func TestMinecraftVarIntAndSLP(t *testing.T) {
	t.Parallel()

	for _, want := range []int32{0, 1, 127, 128, 767, 25565, 2097151} {
		encoded := protocol.AppendVarInt(nil, want)
		got, err := protocol.ReadVarInt(bytes.NewReader(encoded))
		if err != nil || got != want {
			t.Fatalf("VarInt(%d): got (%d, %v)", want, got, err)
		}
	}

	wire := protocol.BuildMinecraftSLPHandshake("127.0.0.1", 25565)
	if len(wire) < 10 {
		t.Fatalf("unexpectedly short SLP handshake: %d bytes", len(wire))
	}

	status, err := protocol.ParseMinecraftStatusJSON([]byte(`{"version":{"name":"1.21.4","protocol":769},"players":{"max":100,"online":5}}`))
	if err != nil || status.Version.Name != "1.21.4" || status.Players.Max != 100 {
		t.Fatalf("ParseMinecraftStatusJSON = (%+v, %v)", status, err)
	}
}

func TestHTTPAndSSHParsers(t *testing.T) {
	t.Parallel()

	banner, ok := protocol.ParseSSHBanner("SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n")
	if !ok || banner != "SSH-2.0-OpenSSH_9.6p1 Debian-3" {
		t.Fatalf("ParseSSHBanner = (%q, %v)", banner, ok)
	}
	if _, badOK := protocol.ParseSSHBanner("HELLO WORLD"); badOK {
		t.Fatalf("non-SSH banner should fail")
	}

	status, srv, ok := protocol.ParseHTTPResponseHead("HTTP/1.1 200 OK\r\nServer: nginx/1.26.2\r\nContent-Length: 0\r\n\r\n")
	if !ok || status != "HTTP/1.1 200 OK" || srv != "nginx/1.26.2" {
		t.Fatalf("ParseHTTPResponseHead = (%q, %q, %v)", status, srv, ok)
	}
}
