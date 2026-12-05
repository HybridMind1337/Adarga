package protocol

import "bytes"

const (
	// FiveM (CitizenFX) connectionless query prefix length (4-byte 0xFFFFFFFF + command).
	fiveMMinPayloadLen = 11

	// RakNetPingID1 is the RakNet Unconnected Ping packet ID (0x01).
	RakNetPingID1 byte = 0x01
	// RakNetPingID2 is the RakNet Unconnected Ping Open Connections packet ID (0x02).
	RakNetPingID2 byte = 0x02
	// RakNetMagicOffset is the L4 payload byte offset of the 16-byte RakNet offline magic.
	RakNetMagicOffset       = 9
	rakNetMinUnconnectedLen = 25

	// WireGuard Handshake Initiation (Type 1) is always 148 bytes on the wire.
	wireGuardTypeHandshakeInit byte   = 0x01
	wireGuardHandshakeBytes    uint16 = 148
	wireGuardHeaderLen                = 4
)

var (
	// RakNetOfflineMagic is the canonical 16-byte RakNet offline magic sequence.
	RakNetOfflineMagic = [16]byte{
		0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe,
		0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
	}
	fiveMCommands = [][]byte{
		[]byte("getinfo"),
		[]byte("getstatus"),
		[]byte("getendpoints"),
	}
)

// IsFiveMQuery reports whether payload is a FiveM / CitizenFX connectionless UDP
// server query (0xFFFFFFFF followed by getinfo/getstatus/getendpoints).
func IsFiveMQuery(payload []byte) bool {
	if len(payload) < fiveMMinPayloadLen || !HasValveConnectionlessHeader(payload) {
		return false
	}
	body := payload[4:]
	for _, cmd := range fiveMCommands {
		if bytes.HasPrefix(body, cmd) {
			return true
		}
	}
	return false
}

// IsRakNetUnconnectedPing reports whether payload is a RakNet Unconnected Ping
// packet (Minecraft Bedrock, Rust, Ark) containing the canonical 16-byte offline magic.
func IsRakNetUnconnectedPing(payload []byte) bool {
	if len(payload) < rakNetMinUnconnectedLen {
		return false
	}
	if payload[0] != RakNetPingID1 && payload[0] != RakNetPingID2 {
		return false
	}
	return bytes.Equal(payload[RakNetMagicOffset:RakNetMagicOffset+len(RakNetOfflineMagic)], RakNetOfflineMagic[:])
}

// IsWireGuardHandshakeInitiation reports whether a UDP payload matches a WireGuard
// Type 1 Handshake Initiation (4-byte header 01 00 00 00 and exact 148-byte UDP payload).
func IsWireGuardHandshakeInitiation(payload []byte, udpPayloadLen uint16) bool {
	if len(payload) < wireGuardHeaderLen || udpPayloadLen != wireGuardHandshakeBytes {
		return false
	}
	return payload[0] == wireGuardTypeHandshakeInit &&
		payload[1] == 0 &&
		payload[2] == 0 &&
		payload[3] == 0
}

// ClassifyUDPQuery returns a canonical label ("fivem", "raknet", "wireguard") if
// payload matches one of the extended game/tunnel flood signatures, else "".
func ClassifyUDPQuery(payload []byte, udpPayloadLen uint16) string {
	switch {
	case IsFiveMQuery(payload):
		return "fivem"
	case IsRakNetUnconnectedPing(payload):
		return "raknet"
	case IsWireGuardHandshakeInitiation(payload, udpPayloadLen):
		return "wireguard"
	default:
		return ""
	}
}
