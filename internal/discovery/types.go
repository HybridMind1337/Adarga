// Package discovery implements zero-config detection of the host system,
// network topology, firewall capabilities, listening services (confirmed via
// active probes), Docker/Pterodactyl containers, log paths, and admin IPs.
package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

// SystemInfo summarizes OS, kernel, virtualization, and eBPF capabilities.
type SystemInfo struct {
	Hostname       string         `json:"hostname"`
	Distro         string         `json:"distro"`
	DistroVersion  string         `json:"distro_version"`
	KernelRelease  string         `json:"kernel_release"`
	KernelMajor    int            `json:"kernel_major"`
	KernelMinor    int            `json:"kernel_minor"`
	Virtualization Virtualization `json:"virtualization"`
	XDP            XDPMode        `json:"xdp"`
	EgressHook     EgressHook     `json:"egress_hook"`
	BPFAvailable   bool           `json:"bpf_available"`
}

// InterfaceInfo describes a single host network interface.
type InterfaceInfo struct {
	Name       string         `json:"name"`
	Index      int            `json:"index"`
	MTU        int            `json:"mtu"`
	SpeedMbps  int64          `json:"speed_mbps"`
	Driver     string         `json:"driver,omitempty"`
	IsUp       bool           `json:"is_up"`
	IsLoopback bool           `json:"is_loopback"`
	IsBridge   bool           `json:"is_bridge"`
	IsPublic   bool           `json:"is_public"`
	Addrs      []netip.Prefix `json:"addrs"`
}

// NetworkInfo summarizes interfaces, routes, DNS servers, and directly connected subnets.
type NetworkInfo struct {
	PrimaryInterface string          `json:"primary_interface"`
	HostIPs          []netip.Addr    `json:"host_ips"`
	Gateways         []netip.Addr    `json:"gateways"`
	DNSServers       []netip.Addr    `json:"dns_servers"`
	LocalSubnets     []netip.Prefix  `json:"local_subnets"`
	Interfaces       []InterfaceInfo `json:"interfaces"`
}

// FirewallInfo reports detected firewall capabilities and foreign chains.
// When Recommended == FirewallNone, ObserveOnly is true and Adarga runs in
// observe-and-alert mode with an explicit operator warning.
type FirewallInfo struct {
	Recommended       FirewallBackendKind `json:"recommended"`
	ObserveOnly       bool                `json:"observe_only"`
	NFTablesAvailable bool                `json:"nftables_available"`
	IPTablesAvailable bool                `json:"iptables_available"`
	IPSetAvailable    bool                `json:"ipset_available"`
	DockerChainsFound bool                `json:"docker_chains_found"`
	Warnings          []string            `json:"warnings,omitempty"`
}

// ServiceInfo describes a listening socket and its actively confirmed protocol.
type ServiceInfo struct {
	ID         string             `json:"id"`
	BindAddr   netip.Addr         `json:"bind_addr"`
	Port       uint16             `json:"port"`
	Transport  protocol.Transport `json:"transport"`
	Protocol   protocol.ID        `json:"protocol"`
	Confirmed  bool               `json:"confirmed"`
	PID        int                `json:"pid,omitempty"`
	Process    string             `json:"process,omitempty"`
	Banner     string             `json:"banner,omitempty"`
	Container  string             `json:"container,omitempty"`
	Attributes map[string]string  `json:"attributes,omitempty"`
}

// PortBinding maps a container port to a host listening port.
type PortBinding struct {
	HostIP        netip.Addr         `json:"host_ip"`
	HostPort      uint16             `json:"host_port"`
	ContainerPort uint16             `json:"container_port"`
	Transport     protocol.Transport `json:"transport"`
}

// ContainerInfo describes a running Docker or Pterodactyl Wings container.
type ContainerInfo struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Image       string            `json:"image"`
	Pterodactyl bool              `json:"pterodactyl"`
	GameHint    protocol.ID       `json:"game_hint"`
	Labels      map[string]string `json:"labels,omitempty"`
	Ports       []PortBinding     `json:"ports,omitempty"`
}

// ContainerEvent signals a real-time container lifecycle change from Docker /events.
type ContainerEvent struct {
	Action      string    `json:"action"` // start, stop, die
	ContainerID string    `json:"container_id"`
	Name        string    `json:"name"`
	At          time.Time `json:"at"`
}

// LogSource identifies an active log file or journald unit to tail.
type LogSource struct {
	Path   string    `json:"path"`
	Format LogFormat `json:"format"`
	Unit   string    `json:"unit,omitempty"`
}

// AdminSession records an automatically detected operator IP and its evidence source.
type AdminSession struct {
	IP     netip.Addr `json:"ip"`
	Source string     `json:"source"` // "ssh_env", "auth_log", "utmp"
}

// Inventory is the complete zero-config snapshot of the host environment.
// Only ActiveAdminIPs enter the automatic whitelist; SuggestedAdminIPs come from
// auth log history and are surfaced in the initial Discord summary for operator review.
type Inventory struct {
	DiscoveredAt      time.Time       `json:"discovered_at"`
	System            SystemInfo      `json:"system"`
	Network           NetworkInfo     `json:"network"`
	Firewall          FirewallInfo    `json:"firewall"`
	Services          []ServiceInfo   `json:"services"`
	Containers        []ContainerInfo `json:"containers"`
	Logs              []LogSource     `json:"logs"`
	ActiveAdminIPs    []AdminSession  `json:"active_admin_ips"`
	SuggestedAdminIPs []AdminSession  `json:"suggested_admin_ips,omitempty"`
}

// InventoryDelta describes live changes detected between two Inventory snapshots.
type InventoryDelta struct {
	Snapshot        Inventory     `json:"snapshot"`
	AddedServices   []ServiceInfo `json:"added_services,omitempty"`
	RemovedServices []ServiceInfo `json:"removed_services,omitempty"`
	Trigger         string        `json:"trigger"`
}

// ContainerClient provides strictly read-only (GET-only) access to the Docker daemon.
type ContainerClient interface {
	NegotiateVersion(ctx context.Context) (string, error)
	ListContainers(ctx context.Context) ([]ContainerInfo, error)
	WatchEvents(ctx context.Context, out chan<- ContainerEvent) error
	Close() error
}

// Discoverer produces full environment snapshots and streams live deltas.
type Discoverer interface {
	Snapshot(ctx context.Context) (Inventory, error)
	Watch(ctx context.Context, updates chan<- InventoryDelta) error
}

// SaveState writes inv as readable indented JSON atomically with 0600 permissions.
func SaveState(path string, inv Inventory) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, defaults.StateDirMode); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}

	raw, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal discovery state: %w", err)
	}
	raw = append(raw, '\n')

	tmp, err := os.CreateTemp(dir, ".adarga-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create state temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if chmodErr := tmp.Chmod(defaults.StoreFileMode); chmodErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod state temp file: %w", chmodErr)
	}
	if _, writeErr := tmp.Write(raw); writeErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("write state temp file: %w", writeErr)
	}
	if syncErr := tmp.Sync(); syncErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync state temp file: %w", syncErr)
	}
	if closeErr := tmp.Close(); closeErr != nil {
		return fmt.Errorf("close state temp file: %w", closeErr)
	}
	if renameErr := os.Rename(tmpPath, clean); renameErr != nil {
		return fmt.Errorf("rename state file: %w", renameErr)
	}
	cleanup = false
	return nil
}
