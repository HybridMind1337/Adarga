// Package protocol defines strongly typed protocol, transport, and traffic
// direction identifiers together with documented wire-format constants and parsers
// shared across discovery probes, packet capture, detection, and signature extraction.
package protocol

import "fmt"

// ID identifies a confirmed application or game protocol.
type ID uint8

const (
	// ProtocolUnknown indicates a service whose protocol was not confirmed by an active probe.
	ProtocolUnknown ID = iota
	// ProtocolGoldSrc is Valve's legacy Half-Life / Counter-Strike 1.6 engine protocol.
	ProtocolGoldSrc
	// ProtocolSource is Valve's Source Engine protocol (CS2, TF2, Garry's Mod, Rust A2S, etc.).
	ProtocolSource
	// ProtocolMinecraft is Minecraft Java Edition (Server List Ping / Netty framing).
	ProtocolMinecraft
	// ProtocolHTTP is plain-text HTTP/1.x or HTTP/2.
	ProtocolHTTP
	// ProtocolHTTPS is TLS-wrapped HTTP.
	ProtocolHTTPS
	// ProtocolSSH is Secure Shell (RFC 4253).
	ProtocolSSH
	// ProtocolSMTP is Simple Mail Transfer Protocol (monitored for outbound spam detection).
	ProtocolSMTP
	// ProtocolCS2 is Counter-Strike 2 (Source 2 engine).
	ProtocolCS2
	// ProtocolRust is Rust Dedicated Server (RakNet / Steam query).
	ProtocolRust
	// ProtocolWoW is World of Warcraft private server (AzerothCore / TrinityCore / MaNGOS).
	ProtocolWoW
	// ProtocolFiveM is FiveM / RedM (CitizenFX) server.
	ProtocolFiveM
	// ProtocolGameGeneric is any other discovered game server or Pterodactyl container.
	ProtocolGameGeneric
)

// IsGame reports whether id represents a latency-sensitive multiplayer game server protocol.
func (id ID) IsGame() bool {
	switch id {
	case ProtocolGoldSrc, ProtocolSource, ProtocolMinecraft,
		ProtocolCS2, ProtocolRust, ProtocolWoW, ProtocolFiveM, ProtocolGameGeneric:
		return true
	case ProtocolUnknown, ProtocolHTTP, ProtocolHTTPS, ProtocolSSH, ProtocolSMTP:
		return false
	default:
		return false
	}
}

// String returns the canonical lowercase identifier for the protocol.
func (id ID) String() string {
	switch id {
	case ProtocolUnknown:
		return "unknown"
	case ProtocolGoldSrc:
		return "goldsrc"
	case ProtocolSource:
		return "source"
	case ProtocolMinecraft:
		return "minecraft"
	case ProtocolHTTP:
		return "http"
	case ProtocolHTTPS:
		return "https"
	case ProtocolSSH:
		return "ssh"
	case ProtocolSMTP:
		return "smtp"
	case ProtocolCS2:
		return "cs2"
	case ProtocolRust:
		return "rust"
	case ProtocolWoW:
		return "wow"
	case ProtocolFiveM:
		return "fivem"
	case ProtocolGameGeneric:
		return "game"
	default:
		return fmt.Sprintf("protocol(%d)", uint8(id))
	}
}

// MarshalText encodes ID as its canonical string name for JSON/text persistence.
func (id ID) MarshalText() ([]byte, error) {
	return []byte(id.String()), nil
}

// UnmarshalText decodes a canonical protocol name into an ID.
func (id *ID) UnmarshalText(text []byte) error {
	switch string(text) {
	case "unknown", "":
		*id = ProtocolUnknown
	case "goldsrc":
		*id = ProtocolGoldSrc
	case "source":
		*id = ProtocolSource
	case "minecraft":
		*id = ProtocolMinecraft
	case "http":
		*id = ProtocolHTTP
	case "https":
		*id = ProtocolHTTPS
	case "ssh":
		*id = ProtocolSSH
	case "smtp":
		*id = ProtocolSMTP
	case "cs2":
		*id = ProtocolCS2
	case "rust":
		*id = ProtocolRust
	case "wow":
		*id = ProtocolWoW
	case "fivem":
		*id = ProtocolFiveM
	case "game":
		*id = ProtocolGameGeneric
	default:
		return fmt.Errorf("unknown protocol %q", string(text))
	}

	return nil
}

// Transport identifies the L4 transport protocol.
type Transport uint8

const (
	// TransportAny matches any transport protocol.
	TransportAny Transport = iota
	// TransportTCP represents IPPROTO_TCP (6).
	TransportTCP
	// TransportUDP represents IPPROTO_UDP (17).
	TransportUDP
	// TransportICMP represents IPPROTO_ICMP (1) or ICMPv6 (58).
	TransportICMP
)

// IPProto numbers from IANA assigned internet protocol numbers.
const (
	IPProtoICMP   uint8 = 1
	IPProtoTCP    uint8 = 6
	IPProtoUDP    uint8 = 17
	IPProtoICMPv6 uint8 = 58
)

// String returns the canonical lowercase transport name.
func (t Transport) String() string {
	switch t {
	case TransportAny:
		return "any"
	case TransportTCP:
		return "tcp"
	case TransportUDP:
		return "udp"
	case TransportICMP:
		return "icmp"
	default:
		return fmt.Sprintf("transport(%d)", uint8(t))
	}
}

// MarshalText encodes Transport as its canonical string name.
func (t Transport) MarshalText() ([]byte, error) {
	return []byte(t.String()), nil
}

// UnmarshalText decodes a transport name into Transport.
func (t *Transport) UnmarshalText(text []byte) error {
	switch string(text) {
	case "any", "":
		*t = TransportAny
	case "tcp":
		*t = TransportTCP
	case "udp":
		*t = TransportUDP
	case "icmp":
		*t = TransportICMP
	default:
		return fmt.Errorf("unknown transport %q", string(text))
	}

	return nil
}

// Direction identifies packet or firewall rule direction relative to the VPS.
type Direction uint8

const (
	// DirectionIngress represents inbound traffic arriving at the VPS.
	DirectionIngress Direction = iota + 1
	// DirectionEgress represents outbound traffic originating from the VPS.
	DirectionEgress
)

// String returns the canonical lowercase direction name.
func (d Direction) String() string {
	switch d {
	case DirectionIngress:
		return "ingress"
	case DirectionEgress:
		return "egress"
	default:
		return fmt.Sprintf("direction(%d)", uint8(d))
	}
}

// MarshalText encodes Direction as its canonical string name.
func (d Direction) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

// UnmarshalText decodes a direction name into Direction.
func (d *Direction) UnmarshalText(text []byte) error {
	switch string(text) {
	case "ingress":
		*d = DirectionIngress
	case "egress":
		*d = DirectionEgress
	default:
		return fmt.Errorf("unknown direction %q", string(text))
	}

	return nil
}
