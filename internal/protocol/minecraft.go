package protocol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

// Minecraft Java Edition Server List Ping (SLP) wire-format constants.
// Reference: https://wiki.vg/Server_List_Ping
const (
	MinecraftPacketHandshake     int32 = 0x00
	MinecraftPacketStatusRequest int32 = 0x00
	MinecraftPacketStatusResp    int32 = 0x00
	MinecraftNextStateStatus     int32 = 1
	// MinecraftSLPProtocolVersion (767 = 1.21) is advertised in status handshakes;
	// Minecraft servers accept any valid version number for status pings.
	MinecraftSLPProtocolVersion int32 = 767

	varIntSegmentBits = 0x7F
	varIntContinueBit = 0x80
	varIntMaxBits     = 35
	varIntStepBits    = 7
	maxSLPJSONBytes   = 1 << 20 // 1 MiB safety cap on status response payload
)

// ErrMalformedMinecraftPacket is returned when a Minecraft VarInt or SLP frame is invalid.
var ErrMalformedMinecraftPacket = errors.New("protocol: malformed minecraft packet")

// MinecraftStatus holds the subset of SLP JSON fields needed for service discovery.
type MinecraftStatus struct {
	Version struct {
		Name     string `json:"name"`
		Protocol int    `json:"protocol"`
	} `json:"version"`
	Players struct {
		Max    int `json:"max"`
		Online int `json:"online"`
	} `json:"players"`
}

// AppendVarInt encodes v using Minecraft's unsigned 7-bit LEB128 VarInt encoding.
func AppendVarInt(dst []byte, v int32) []byte {
	u := uint32(v) //nolint:gosec // Minecraft VarInt uses two's-complement 32-bit bit pattern by specification.
	for {
		if (u & ^uint32(varIntSegmentBits)) == 0 {
			return append(dst, byte(u))
		}
		dst = append(dst, byte((u&varIntSegmentBits)|varIntContinueBit)) //nolint:gosec // Masked to 7 bits + continue bit (fits in uint8).
		u >>= varIntStepBits
	}
}

// ReadVarInt decodes a Minecraft VarInt from r, rejecting encodings longer than 5 bytes.
func ReadVarInt(r io.ByteReader) (int32, error) {
	var (
		result uint32
		shift  uint
	)
	for {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		result |= uint32(b&varIntSegmentBits) << shift
		if (b & varIntContinueBit) == 0 {
			return int32(result), nil //nolint:gosec // Restores exact two's-complement 32-bit VarInt value.
		}
		shift += varIntStepBits
		if shift >= varIntMaxBits {
			return 0, ErrMalformedMinecraftPacket
		}
	}
}

// BuildMinecraftSLPHandshake builds the framed handshake + status request payload
// sent over TCP to confirm a live Minecraft Java Edition server.
func BuildMinecraftSLPHandshake(host string, port uint16) []byte {
	// Inner handshake body: packetID(0x00) + protoVer + hostLen + host + port(BE uint16) + nextState(1).
	var body []byte
	body = AppendVarInt(body, MinecraftPacketHandshake)
	body = AppendVarInt(body, MinecraftSLPProtocolVersion)
	body = AppendVarInt(body, int32(len(host))) //nolint:gosec // Hostname length is bounded well below int32 max.
	body = append(body, host...)
	body = binary.BigEndian.AppendUint16(body, port)
	body = AppendVarInt(body, MinecraftNextStateStatus)

	// Frame 1: handshake packet.
	var wire []byte
	wire = AppendVarInt(wire, int32(len(body))) //nolint:gosec // Frame size is bounded by hostname length.
	wire = append(wire, body...)

	// Frame 2: empty status request packet (length=1, packetID=0x00).
	wire = AppendVarInt(wire, 1)
	wire = AppendVarInt(wire, MinecraftPacketStatusRequest)

	return wire
}

// ParseMinecraftStatusJSON parses the JSON body of a Minecraft SLP status response.
func ParseMinecraftStatusJSON(raw []byte) (MinecraftStatus, error) {
	if len(raw) == 0 || len(raw) > maxSLPJSONBytes {
		return MinecraftStatus{}, ErrMalformedMinecraftPacket
	}

	var status MinecraftStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		return MinecraftStatus{}, ErrMalformedMinecraftPacket
	}
	if status.Version.Name == "" && status.Version.Protocol == 0 && status.Players.Max == 0 {
		return MinecraftStatus{}, ErrMalformedMinecraftPacket
	}

	return status, nil
}
