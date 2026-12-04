package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// Valve GoldSrc and Source Engine connectionless UDP packet constants.
// Reference: https://developer.valvesoftware.com/wiki/Server_queries
const (
	// ValveConnectionlessPrefix is the 4-byte little/big-endian header (-1 / 0xFFFFFFFF)
	// marking a single-packet connectionless GoldSrc/Source query or response.
	ValveConnectionlessPrefix uint32 = 0xFFFFFFFF
	// ValveSplitPacketPrefix (-2 / 0xFFFFFFFE) marks a multi-packet split response.
	ValveSplitPacketPrefix uint32 = 0xFFFFFFFE
	// ValveHeaderLen is the byte length of the 4-byte prefix + 1-byte message type.
	ValveHeaderLen = 5
	// ValveChallengeLen is the 4-byte challenge token size returned in S2C_CHALLENGE.
	ValveChallengeLen = 4

	// A2SInfoRequestHeader ('T') initiates an A2S_INFO query.
	A2SInfoRequestHeader byte = 0x54
	// A2SPlayerRequestHeader ('U') initiates an A2S_PLAYER query.
	A2SPlayerRequestHeader byte = 0x55
	// A2SRulesRequestHeader ('V') initiates an A2S_RULES query.
	A2SRulesRequestHeader byte = 0x56
	// S2CChallengeHeader ('A') carries a 4-byte anti-reflection challenge token.
	S2CChallengeHeader byte = 0x41
	// S2AInfoSourceHeader ('I') carries a Source Engine A2S_INFO response.
	S2AInfoSourceHeader byte = 0x49
	// S2AInfoGoldSrcHeader ('m') carries a legacy GoldSrc A2S_INFO response.
	S2AInfoGoldSrcHeader byte = 0x6D

	// A2SInfoPayload is the null-terminated query string required by Valve servers.
	A2SInfoPayload = "Source Engine Query\x00"
)

// ErrMalformedValvePacket is returned when a UDP payload does not match Valve framing.
var ErrMalformedValvePacket = errors.New("protocol: malformed goldsrc/source packet")

// ValveServerInfo holds parsed metadata from a confirmed A2S_INFO response.
type ValveServerInfo struct {
	Protocol   ID
	Name       string
	Map        string
	Folder     string
	Game       string
	Players    uint8
	MaxPlayers uint8
}

// HasValveConnectionlessHeader reports whether payload starts with 0xFFFFFFFF.
func HasValveConnectionlessHeader(payload []byte) bool {
	if len(payload) < ValveHeaderLen {
		return false
	}

	return binary.BigEndian.Uint32(payload[:4]) == ValveConnectionlessPrefix
}

// BuildA2SInfoRequest constructs a valid A2S_INFO UDP datagram, optionally
// appending a 4-byte challenge token returned by an S2C_CHALLENGE response.
func BuildA2SInfoRequest(challenge []byte) []byte {
	buf := make([]byte, 0, ValveHeaderLen+len(A2SInfoPayload)+len(challenge))
	buf = binary.BigEndian.AppendUint32(buf, ValveConnectionlessPrefix)
	buf = append(buf, A2SInfoRequestHeader)
	buf = append(buf, A2SInfoPayload...)
	if len(challenge) == ValveChallengeLen {
		buf = append(buf, challenge...)
	}

	return buf
}

// ParseValveChallenge extracts the 4-byte challenge token from an S2C_CHALLENGE
// ('A') packet, returning ok=false if payload is not a challenge response.
func ParseValveChallenge(payload []byte) ([]byte, bool) {
	if !HasValveConnectionlessHeader(payload) {
		return nil, false
	}
	if payload[4] != S2CChallengeHeader || len(payload) < ValveHeaderLen+ValveChallengeLen {
		return nil, false
	}

	token := make([]byte, ValveChallengeLen)
	copy(token, payload[ValveHeaderLen:ValveHeaderLen+ValveChallengeLen])
	return token, true
}

// ParseValveInfo decodes either a Source ('I') or legacy GoldSrc ('m') A2S_INFO response.
func ParseValveInfo(payload []byte) (ValveServerInfo, error) {
	if !HasValveConnectionlessHeader(payload) {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}

	switch payload[4] {
	case S2AInfoSourceHeader:
		return parseSourceInfo(payload[ValveHeaderLen:])
	case S2AInfoGoldSrcHeader:
		return parseGoldSrcInfo(payload[ValveHeaderLen:])
	default:
		return ValveServerInfo{}, ErrMalformedValvePacket
	}
}

func parseSourceInfo(body []byte) (ValveServerInfo, error) {
	// Source A2S_INFO layout: protocol(1) + name\0 + map\0 + folder\0 + game\0 + appID(2) + players(1) + maxPlayers(1)...
	if len(body) < 2 {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}
	cur := body[1:] // skip protocol byte

	name, cur, ok := readCString(cur)
	if !ok {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}
	mapName, cur, ok := readCString(cur)
	if !ok {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}
	folder, cur, ok := readCString(cur)
	if !ok {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}
	game, cur, ok := readCString(cur)
	if !ok {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}

	info := ValveServerInfo{
		Protocol: ProtocolSource,
		Name:     name,
		Map:      mapName,
		Folder:   folder,
		Game:     game,
	}
	if len(cur) >= 4 {
		info.Players = cur[2]
		info.MaxPlayers = cur[3]
	}

	return info, nil
}

func parseGoldSrcInfo(body []byte) (ValveServerInfo, error) {
	// Legacy GoldSrc ('m') layout: address\0 + name\0 + map\0 + folder\0 + game\0 + players(1) + maxPlayers(1)...
	_, cur, ok := readCString(body) // server address string
	if !ok {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}
	name, cur, ok := readCString(cur)
	if !ok {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}
	mapName, cur, ok := readCString(cur)
	if !ok {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}
	folder, cur, ok := readCString(cur)
	if !ok {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}
	game, cur, ok := readCString(cur)
	if !ok {
		return ValveServerInfo{}, ErrMalformedValvePacket
	}

	info := ValveServerInfo{
		Protocol: ProtocolGoldSrc,
		Name:     name,
		Map:      mapName,
		Folder:   folder,
		Game:     game,
	}
	if len(cur) >= 2 {
		info.Players = cur[0]
		info.MaxPlayers = cur[1]
	}

	return info, nil
}

func readCString(b []byte) (str string, rest []byte, ok bool) {
	before, after, found := bytes.Cut(b, []byte{0})
	if !found {
		return "", nil, false
	}

	return string(before), after, true
}
