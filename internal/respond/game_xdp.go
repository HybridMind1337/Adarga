package respond

import (
	"fmt"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	gameQueryMinSamples = 3
	exactByteMask       = 0xFF
)

// BuildGameQueryXDPFilters inspects sampled ingress UDP packets on dstPort and
// returns narrow, fail-open XDP payload filters matching ONLY connectionless
// server-browser query floods (Valve A2S_INFO/A2S_PLAYER/A2S_RULES, FiveM
// getinfo/getstatus, RakNet Unconnected Ping).
//
// Because every returned filter matches strict protocol query headers (never a
// wildcard port drop), connected in-game player traffic is completely unaffected.
func BuildGameQueryXDPFilters(dstPort uint16, samples []capture.PacketSample, ttl time.Duration) []capture.XDPFilter {
	if dstPort == 0 || len(samples) == 0 {
		return nil
	}
	if ttl <= 0 {
		ttl = defaults.GameQueryXDPFilterTTL
	}
	if ttl > defaults.ShieldModeTTL {
		ttl = defaults.ShieldModeTTL
	}

	var a2sInfo, a2sPlayer, a2sRules, fiveM, rakNet int
	for i := range samples {
		s := &samples[i]
		if s.Direction != protocol.DirectionIngress || s.Transport != protocol.TransportUDP || s.DstPort != dstPort {
			continue
		}
		payload := s.Payload[:s.PayloadLen]
		switch {
		case protocol.HasValveConnectionlessHeader(payload):
			switch payload[4] {
			case protocol.A2SInfoRequestHeader:
				a2sInfo++
			case protocol.A2SPlayerRequestHeader:
				a2sPlayer++
			case protocol.A2SRulesRequestHeader:
				a2sRules++
			default:
				if protocol.IsFiveMQuery(payload) {
					fiveM++
				}
			}
		case protocol.IsRakNetUnconnectedPing(payload):
			rakNet++
		}
	}

	var out []capture.XDPFilter
	if a2sInfo >= gameQueryMinSamples {
		out = append(out, buildValveQueryFilter(dstPort, protocol.A2SInfoRequestHeader, "a2s-info", ttl))
	}
	if a2sPlayer >= gameQueryMinSamples {
		out = append(out, buildValveQueryFilter(dstPort, protocol.A2SPlayerRequestHeader, "a2s-player", ttl))
	}
	if a2sRules >= gameQueryMinSamples {
		out = append(out, buildValveQueryFilter(dstPort, protocol.A2SRulesRequestHeader, "a2s-rules", ttl))
	}
	if fiveM >= gameQueryMinSamples {
		out = append(out, buildFiveMQueryFilter(dstPort, ttl))
	}
	if rakNet >= gameQueryMinSamples {
		out = append(out, buildRakNetPingFilter(dstPort, ttl))
	}
	return out
}

func buildValveQueryFilter(dstPort uint16, opcode byte, label string, ttl time.Duration) capture.XDPFilter {
	var m capture.PayloadMatch
	m.Offset = 0
	m.Length = protocol.ValveHeaderLen
	m.Value[0], m.Value[1], m.Value[2], m.Value[3], m.Value[4] = exactByteMask, exactByteMask, exactByteMask, exactByteMask, opcode
	for i := range protocol.ValveHeaderLen {
		m.Mask[i] = exactByteMask
	}
	var matches [capture.MaxPayloadMatches]capture.PayloadMatch
	matches[0] = m
	return capture.XDPFilter{
		ID:         fmt.Sprintf("game-%s-%d", label, dstPort),
		DstPort:    dstPort,
		Transport:  protocol.TransportUDP,
		Matches:    matches,
		MatchCount: 1,
		Duration:   ttl,
	}
}

func buildFiveMQueryFilter(dstPort uint16, ttl time.Duration) capture.XDPFilter {
	// Matches 0xFFFFFFFF + "get" (covers getinfo, getstatus, getendpoints).
	const fiveMQueryPrefixLen uint8 = 7
	prefix := [fiveMQueryPrefixLen]byte{exactByteMask, exactByteMask, exactByteMask, exactByteMask, 'g', 'e', 't'}
	var m capture.PayloadMatch
	m.Offset = 0
	m.Length = fiveMQueryPrefixLen
	copy(m.Value[:], prefix[:])
	for i := range prefix {
		m.Mask[i] = exactByteMask
	}
	var matches [capture.MaxPayloadMatches]capture.PayloadMatch
	matches[0] = m
	return capture.XDPFilter{
		ID:         fmt.Sprintf("game-fivem-query-%d", dstPort),
		DstPort:    dstPort,
		Transport:  protocol.TransportUDP,
		Matches:    matches,
		MatchCount: 1,
		Duration:   ttl,
	}
}

func buildRakNetPingFilter(dstPort uint16, ttl time.Duration) capture.XDPFilter {
	// Clause 0: byte 0 is 0x01 or 0x02 (mask 0xFC matches 0x00..0x03; combined with
	// 16-byte offline magic at offset 9, zero false positives against gameplay).
	var m0 capture.PayloadMatch
	m0.Offset = 0
	m0.Length = 1
	m0.Value[0] = protocol.RakNetPingID1
	m0.Mask[0] = 0xFC

	var m1 capture.PayloadMatch
	m1.Offset = protocol.RakNetMagicOffset
	m1.Length = uint8(len(protocol.RakNetOfflineMagic))
	copy(m1.Value[:], protocol.RakNetOfflineMagic[:])
	for i := range len(protocol.RakNetOfflineMagic) {
		m1.Mask[i] = exactByteMask
	}

	var matches [capture.MaxPayloadMatches]capture.PayloadMatch
	matches[0] = m0
	matches[1] = m1
	return capture.XDPFilter{
		ID:         fmt.Sprintf("game-raknet-ping-%d", dstPort),
		DstPort:    dstPort,
		Transport:  protocol.TransportUDP,
		Matches:    matches,
		MatchCount: capture.MaxPayloadMatches,
		Duration:   ttl,
	}
}
