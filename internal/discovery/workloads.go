package discovery

import (
	"fmt"
	"slices"
	"strings"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	// Per-server PPS budgets added automatically to host volumetric/egress floors
	// for each discovered active game server so multi-game VPS hosts (e.g. 10+
	// simultaneous CS 1.6, CS2, Rust, Minecraft, and WoW servers) scale cleanly.
	ppsBudgetGoldSrc   = 5000.0
	ppsBudgetSource    = 7000.0
	ppsBudgetCS2       = 8000.0
	ppsBudgetRust      = 15000.0
	ppsBudgetMinecraft = 6000.0
	ppsBudgetWoW       = 5000.0
	ppsBudgetFiveM     = 8000.0
	ppsBudgetGeneric   = 6000.0

	rustUDPPortFloorPPS = 25000.0

	valvePortMin     uint16 = 27000
	valvePortMax     uint16 = 27200
	rustPortMin      uint16 = 28015
	rustPortMax      uint16 = 28099
	minecraftTCPMin  uint16 = 25565
	minecraftTCPMax  uint16 = 25699
	minecraftUDPMin  uint16 = 19132
	minecraftUDPMax  uint16 = 19199
	wowAuthPort      uint16 = 3724
	wowWorldPortMin  uint16 = 8085
	wowWorldPortMax  uint16 = 8095
	fiveMPortMin     uint16 = 30100
	fiveMPortMax     uint16 = 30200
	gameAltPortMin   uint16 = 7777
	gameAltPortMax   uint16 = 7800
	palworldPortBase uint16 = 8211
)

// WorkloadProfile summarizes all discovered multiplayer game servers on a VPS
// and computes dynamically scaled protection floors and protected game ports.
type WorkloadProfile struct {
	TotalGameServers   int                    `json:"total_game_servers"`
	ByProtocol         map[string]int         `json:"by_protocol,omitempty"`
	VolumetricFloorPPS float64                `json:"volumetric_floor_pps"`
	EgressFloorPPS     float64                `json:"egress_floor_pps"`
	GameUDPPorts       map[uint16]protocol.ID `json:"-"`
	GameTCPPorts       map[uint16]protocol.ID `json:"-"`
}

// UDPPortFloor returns the safe per-port UDP flood threshold for dstPort based on
// the discovered game workload (Rust 25k, CS 1.6/CS2/FiveM/Bedrock 20k, non-game 8k).
func (p WorkloadProfile) UDPPortFloor(dstPort uint16) float64 {
	if proto, ok := p.GameUDPPorts[dstPort]; ok {
		if proto == protocol.ProtocolRust {
			return rustUDPPortFloorPPS
		}
		return defaults.MinUDPGamePortFloodFloorPPS
	}
	return defaults.MinUDPFloodFloorPPS
}

// IsGameUDPPort reports whether dstPort serves a discovered multiplayer UDP game server.
func (p WorkloadProfile) IsGameUDPPort(dstPort uint16) bool {
	_, ok := p.GameUDPPorts[dstPort]
	return ok
}

// IsGameTCPPort reports whether dstPort serves a discovered multiplayer TCP game server
// (e.g. Minecraft Java, World of Warcraft Auth/World, Rust RCON, FiveM, Pterodactyl).
func (p WorkloadProfile) IsGameTCPPort(dstPort uint16) bool {
	_, ok := p.GameTCPPorts[dstPort]
	return ok
}

// ProtectedGamePorts returns a sorted deduplicated slice of all discovered TCP and UDP
// game ports that must never receive blind port-wide rate-limit or drop rules.
func (p WorkloadProfile) ProtectedGamePorts() []uint16 {
	seen := make(map[uint16]struct{}, len(p.GameUDPPorts)+len(p.GameTCPPorts))
	for port := range p.GameUDPPorts {
		seen[port] = struct{}{}
	}
	for port := range p.GameTCPPorts {
		seen[port] = struct{}{}
	}
	out := make([]uint16, 0, len(seen))
	for port := range seen {
		out = append(out, port)
	}
	slices.Sort(out)
	return out
}

// EnrichGameWorkloads classifies discovered services using process names, Docker /
// Pterodactyl container hints, and well-known game port ranges so CS 1.6, CS2, Rust,
// Minecraft, WoW, and FiveM workloads are always recognized even when active probes
// cannot complete or the protocol is binary/proprietary (e.g. WoW, Rust, CS2).
func EnrichGameWorkloads(services []ServiceInfo, containers []ContainerInfo) {
	byContainer := make(map[string]ContainerInfo, len(containers))
	for i := range containers {
		byContainer[containers[i].Name] = containers[i]
	}

	for i := range services {
		svc := &services[i]
		if svc.Protocol == protocol.ProtocolSSH || svc.Protocol == protocol.ProtocolHTTP ||
			svc.Protocol == protocol.ProtocolHTTPS || svc.Protocol == protocol.ProtocolSMTP {
			continue
		}

		// Upgrade generic Source probe to CS2 or Rust when process/container confirms it.
		if hint := classifyFromContainerAndProcess(svc, byContainer); hint != protocol.ProtocolUnknown {
			if svc.Protocol == protocol.ProtocolUnknown || svc.Protocol == protocol.ProtocolSource {
				svc.Protocol = hint
			}
		}

		if svc.Protocol == protocol.ProtocolUnknown {
			svc.Protocol = classifyFromWellKnownGamePort(svc.Port, svc.Transport)
		}
	}
}

// SummarizeWorkloads inspects inv and computes the dynamically scaled host floors
// and protected TCP/UDP game port maps based on how many game servers are running.
func SummarizeWorkloads(inv Inventory) WorkloadProfile {
	prof := WorkloadProfile{
		ByProtocol:         make(map[string]int),
		VolumetricFloorPPS: defaults.MinVolumetricFloorPPS,
		EgressFloorPPS:     defaults.MinEgressAbuseFloorPPS,
		GameUDPPorts:       make(map[uint16]protocol.ID),
		GameTCPPorts:       make(map[uint16]protocol.ID),
	}

	byContainer := make(map[string]ContainerInfo, len(inv.Containers))
	for i := range inv.Containers {
		byContainer[inv.Containers[i].Name] = inv.Containers[i]
	}

	// Deduplicate distinct game server instances by container name, PID, or primary port
	// so multi-port servers (e.g. Rust UDP+RCON+Query or WoW Auth+World) count cleanly once.
	serverProto := make(map[string]protocol.ID)
	for i := range inv.Services {
		svc := &inv.Services[i]
		proto := svc.Protocol
		if proto == protocol.ProtocolUnknown {
			proto = classifyFromContainerAndProcess(svc, byContainer)
		}
		if proto == protocol.ProtocolUnknown {
			proto = classifyFromWellKnownGamePort(svc.Port, svc.Transport)
		}
		if !proto.IsGame() {
			continue
		}

		switch svc.Transport {
		case protocol.TransportUDP:
			prof.GameUDPPorts[svc.Port] = proto
		case protocol.TransportTCP:
			prof.GameTCPPorts[svc.Port] = proto
		case protocol.TransportAny, protocol.TransportICMP:
		}

		instanceKey := gameInstanceKey(svc, proto)
		if existing, ok := serverProto[instanceKey]; !ok || existing == protocol.ProtocolGameGeneric {
			serverProto[instanceKey] = proto
		}
	}

	// Also account for running Pterodactyl / game containers even if no host socket matched yet.
	addContainerWorkloads(inv.Containers, &prof, serverProto)

	var addedPPS float64
	for _, proto := range serverProto {
		prof.TotalGameServers++
		prof.ByProtocol[proto.String()]++
		addedPPS += perServerPPSBudget(proto)
	}
	prof.VolumetricFloorPPS = defaults.MinVolumetricFloorPPS + addedPPS
	prof.EgressFloorPPS = defaults.MinEgressAbuseFloorPPS + addedPPS
	return prof
}

func addContainerWorkloads(containers []ContainerInfo, prof *WorkloadProfile, serverProto map[string]protocol.ID) {
	for i := range containers {
		c := &containers[i]
		proto := c.GameHint
		if proto == protocol.ProtocolUnknown && c.Pterodactyl {
			proto = protocol.ProtocolGameGeneric
		}
		if !proto.IsGame() {
			continue
		}
		for _, pb := range c.Ports {
			if pb.HostPort == 0 {
				continue
			}
			switch pb.Transport {
			case protocol.TransportUDP:
				prof.GameUDPPorts[pb.HostPort] = proto
			case protocol.TransportTCP:
				prof.GameTCPPorts[pb.HostPort] = proto
			case protocol.TransportAny, protocol.TransportICMP:
			}
		}
		key := "container:" + c.Name
		if _, ok := serverProto[key]; !ok {
			serverProto[key] = proto
		}
	}
}

func classifyFromContainerAndProcess(svc *ServiceInfo, byContainer map[string]ContainerInfo) protocol.ID {
	if svc.Container != "" {
		if c, ok := byContainer[svc.Container]; ok {
			if c.GameHint.IsGame() {
				return c.GameHint
			}
			if c.Pterodactyl {
				return protocol.ProtocolGameGeneric
			}
		}
	}

	proc := strings.ToLower(strings.TrimSpace(svc.Process))
	if proc == "" {
		return protocol.ProtocolUnknown
	}
	switch {
	case strings.Contains(proc, "hlds"), strings.Contains(proc, "rehlds"):
		return protocol.ProtocolGoldSrc
	case proc == "cs2" || strings.HasPrefix(proc, "cs2"):
		return protocol.ProtocolCS2
	case strings.Contains(proc, "srcds"):
		return protocol.ProtocolSource
	case strings.Contains(proc, "rustdedicated") || strings.Contains(proc, "rust"):
		return protocol.ProtocolRust
	case strings.Contains(proc, "worldserver"), strings.Contains(proc, "authserver"),
		strings.Contains(proc, "mangos"), strings.Contains(proc, "realmd"), strings.Contains(proc, "trinity"), strings.Contains(proc, "acore"):
		return protocol.ProtocolWoW
	case strings.Contains(proc, "fxserver"), strings.Contains(proc, "fivem"):
		return protocol.ProtocolFiveM
	case strings.Contains(proc, "bedrock"), strings.Contains(proc, "minecraft"):
		return protocol.ProtocolMinecraft
	case strings.Contains(proc, "java") && ((svc.Port >= minecraftTCPMin && svc.Port <= minecraftTCPMax) || (svc.Port >= minecraftUDPMin && svc.Port <= minecraftUDPMax)):
		return protocol.ProtocolMinecraft
	case strings.Contains(proc, "valheim"), strings.Contains(proc, "palserver"), strings.Contains(proc, "shootergame"), strings.Contains(proc, "terraria"):
		return protocol.ProtocolGameGeneric
	default:
		return protocol.ProtocolUnknown
	}
}

func classifyFromWellKnownGamePort(port uint16, tr protocol.Transport) protocol.ID {
	switch {
	case tr == protocol.TransportUDP && port >= valvePortMin && port <= valvePortMax:
		return protocol.ProtocolSource
	case port >= rustPortMin && port <= rustPortMax:
		return protocol.ProtocolRust
	case tr == protocol.TransportTCP && port >= minecraftTCPMin && port <= minecraftTCPMax:
		return protocol.ProtocolMinecraft
	case tr == protocol.TransportUDP && port >= minecraftUDPMin && port <= minecraftUDPMax:
		return protocol.ProtocolMinecraft
	case tr == protocol.TransportTCP && (port == wowAuthPort || (port >= wowWorldPortMin && port <= wowWorldPortMax)):
		return protocol.ProtocolWoW
	case port >= fiveMPortMin && port <= fiveMPortMax:
		return protocol.ProtocolFiveM
	case tr == protocol.TransportUDP && ((port >= gameAltPortMin && port <= gameAltPortMax) || port == palworldPortBase):
		return protocol.ProtocolGameGeneric
	default:
		return protocol.ProtocolUnknown
	}
}

func gameInstanceKey(svc *ServiceInfo, proto protocol.ID) string {
	if svc.Container != "" {
		return "container:" + svc.Container
	}
	if svc.PID > 0 {
		return fmt.Sprintf("pid:%d", svc.PID)
	}
	return fmt.Sprintf("port:%s:%d", proto.String(), svc.Port)
}

func perServerPPSBudget(proto protocol.ID) float64 {
	switch proto {
	case protocol.ProtocolGoldSrc:
		return ppsBudgetGoldSrc
	case protocol.ProtocolSource:
		return ppsBudgetSource
	case protocol.ProtocolCS2:
		return ppsBudgetCS2
	case protocol.ProtocolRust:
		return ppsBudgetRust
	case protocol.ProtocolMinecraft:
		return ppsBudgetMinecraft
	case protocol.ProtocolWoW:
		return ppsBudgetWoW
	case protocol.ProtocolFiveM:
		return ppsBudgetFiveM
	case protocol.ProtocolGameGeneric:
		return ppsBudgetGeneric
	case protocol.ProtocolUnknown, protocol.ProtocolHTTP, protocol.ProtocolHTTPS, protocol.ProtocolSSH, protocol.ProtocolSMTP:
		return 0
	default:
		return 0
	}
}
