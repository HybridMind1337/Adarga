package protocol_test

import (
	"testing"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestExtendedUDPProtocolClassification(t *testing.T) {
	t.Parallel()

	fiveM := append([]byte{0xff, 0xff, 0xff, 0xff}, []byte("getinfo xyz")...)
	if got := protocol.ClassifyUDPQuery(fiveM, uint16(len(fiveM))); got != "fivem" {
		t.Fatalf("ClassifyUDPQuery(FiveM) = %q, want fivem", got)
	}

	raknet := make([]byte, 25)
	raknet[0] = 0x01
	copy(raknet[9:], []byte{0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78})
	if got := protocol.ClassifyUDPQuery(raknet, 25); got != "raknet" {
		t.Fatalf("ClassifyUDPQuery(RakNet) = %q, want raknet", got)
	}

	wg := make([]byte, 64)
	wg[0] = 0x01
	if got := protocol.ClassifyUDPQuery(wg, 148); got != "wireguard" {
		t.Fatalf("ClassifyUDPQuery(WireGuard) = %q, want wireguard", got)
	}
	if got := protocol.ClassifyUDPQuery(wg, 200); got != "" {
		t.Fatalf("WireGuard with wrong UDP payload len 200 should not match, got %q", got)
	}
	if got := protocol.ClassifyUDPQuery(wg, 0); got != "" {
		t.Fatalf("GoldSrc seq 01 00 00 00 with unknown UDP payload len 0 must not match WireGuard, got %q", got)
	}
}
