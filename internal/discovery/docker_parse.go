package discovery

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

type dockerContainerJSON struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	Labels map[string]string `json:"Labels"`
	Ports  []struct {
		IP          string `json:"IP"`
		PrivatePort uint16 `json:"PrivatePort"`
		PublicPort  uint16 `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
}

func convertDockerContainer(rc dockerContainerJSON) ContainerInfo {
	name := ""
	if len(rc.Names) > 0 {
		name = strings.TrimPrefix(rc.Names[0], "/")
	}

	ports := make([]PortBinding, 0, len(rc.Ports))
	for _, p := range rc.Ports {
		if p.PublicPort == 0 {
			continue
		}
		var hostIP netip.Addr
		if p.IP != "" {
			if parsed, err := netx.ParseAddr(p.IP); err == nil {
				hostIP = parsed
			}
		}
		tr := protocol.TransportTCP
		if strings.EqualFold(p.Type, "udp") {
			tr = protocol.TransportUDP
		}
		ports = append(ports, PortBinding{
			HostIP:        hostIP,
			HostPort:      p.PublicPort,
			ContainerPort: p.PrivatePort,
			Transport:     tr,
		})
	}

	ptero := isPterodactylContainer(rc.Labels, rc.Image, name)
	return ContainerInfo{
		ID:          rc.ID,
		Name:        name,
		Image:       rc.Image,
		Pterodactyl: ptero,
		GameHint:    inferGameHint(rc.Image, name, rc.Labels),
		Labels:      rc.Labels,
		Ports:       ports,
	}
}

func isPterodactylContainer(labels map[string]string, image, name string) bool {
	if strings.EqualFold(labels["Service"], "Pterodactyl") {
		return true
	}
	for k := range labels {
		lower := strings.ToLower(k)
		if strings.Contains(lower, "pterodactyl") || strings.Contains(lower, "pelican") {
			return true
		}
	}
	combined := strings.ToLower(image + " " + name)
	return strings.Contains(combined, "pterodactyl") || strings.Contains(combined, "yolks")
}

func inferGameHint(image, name string, labels map[string]string) protocol.ID {
	combined := strings.ToLower(image + " " + name + " " + labels["Service"])
	switch {
	case strings.Contains(combined, "hlds"), strings.Contains(combined, "goldsrc"), strings.Contains(combined, "cs16"), strings.Contains(combined, "rehlds"):
		return protocol.ProtocolGoldSrc
	case strings.Contains(combined, "cs2"), strings.Contains(combined, "counter-strike-2"):
		return protocol.ProtocolCS2
	case strings.Contains(combined, "rust"):
		return protocol.ProtocolRust
	case strings.Contains(combined, "azerothcore"), strings.Contains(combined, "trinitycore"), strings.Contains(combined, "cmangos"), strings.Contains(combined, "mangos"), strings.Contains(combined, "worldserver"), strings.Contains(combined, "wow"):
		return protocol.ProtocolWoW
	case strings.Contains(combined, "fivem"), strings.Contains(combined, "fxserver"), strings.Contains(combined, "redm"), strings.Contains(combined, "txadmin"):
		return protocol.ProtocolFiveM
	case strings.Contains(combined, "srcds"), strings.Contains(combined, "source"), strings.Contains(combined, "tf2"), strings.Contains(combined, "gmod"):
		return protocol.ProtocolSource
	case strings.Contains(combined, "minecraft"), strings.Contains(combined, "paper"), strings.Contains(combined, "spigot"), strings.Contains(combined, "purpur"), strings.Contains(combined, "velocity"), strings.Contains(combined, "bungee"), strings.Contains(combined, "bedrock"), strings.Contains(combined, "geyser"), strings.Contains(combined, "itzg"):
		return protocol.ProtocolMinecraft
	case strings.Contains(combined, "valheim"), strings.Contains(combined, "palworld"), strings.Contains(combined, "terraria"), strings.Contains(combined, "dayz"), strings.Contains(combined, "ark"), strings.Contains(combined, "pterodactyl"), strings.Contains(combined, "yolks"):
		return protocol.ProtocolGameGeneric
	default:
		return protocol.ProtocolUnknown
	}
}

func readDockerEvents(ctx context.Context, r io.Reader, out chan<- ContainerEvent) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, maxDockerEventLineLen), maxDockerEventLineLen)

	for scanner.Scan() {
		var raw struct {
			Action string `json:"Action"`
			ID     string `json:"id"`
			Time   int64  `json:"time"`
			Actor  struct {
				ID         string            `json:"ID"`
				Attributes map[string]string `json:"Attributes"`
			} `json:"Actor"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &raw); err != nil {
			continue
		}

		id := raw.Actor.ID
		if id == "" {
			id = raw.ID
		}
		ev := ContainerEvent{
			Action:      raw.Action,
			ContainerID: id,
			Name:        raw.Actor.Attributes["name"],
			At:          time.Unix(raw.Time, 0).UTC(),
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("docker events cancelled: %w", ctx.Err())
		case out <- ev:
		}
	}

	if err := scanner.Err(); err != nil && ctx.Err() == nil {
		return fmt.Errorf("read docker events stream: %w", err)
	}

	return nil
}
