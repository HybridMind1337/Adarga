// Package fleet implements Adarga's optional Multi-VPS Fleet Hub server,
// embedded zero-dependency SOC Web Dashboard, and agent synchronization client
// for cross-node threat sharing and fleet-wide operator visibility.
package fleet

import (
	"net/netip"
	"time"

	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	// DefaultHubListenAddr is the default HTTP listen address for `adarga hub`.
	DefaultHubListenAddr = "0.0.0.0:9478"
	// DefaultSyncInterval is how often an Adarga agent syncs with the Fleet Hub.
	DefaultSyncInterval = 15 * time.Second
	// DefaultNodeStaleAfter marks a node offline after missing heartbeats.
	DefaultNodeStaleAfter = 45 * time.Second
	// DefaultFleetBanTTL is the fallback TTL for operator-created fleet bans.
	DefaultFleetBanTTL = 30 * time.Minute
	// MaxFleetBans bounds active fleet-wide ban entries in memory and storage.
	MaxFleetBans = 10000
	// MaxFleetNodes bounds registered VPS nodes tracked by a single Hub.
	MaxFleetNodes = 512
	// MaxSyncBodyBytes limits HTTP JSON request payload sizes on the Hub API.
	MaxSyncBodyBytes = 256 * 1024
	// MaxHubHeaderBytes limits HTTP header size on the Hub server.
	MaxHubHeaderBytes = 64 * 1024
	// HubIdleTimeout bounds idle HTTP keep-alive connections on the Hub.
	HubIdleTimeout = 60 * time.Second
	// FleetReasonPrefix tags locally applied fleet bans so nodes never echo them back.
	FleetReasonPrefix = "fleet:"
	// MetaKeySharedBans is the bbolt meta key persisting active fleet bans.
	MetaKeySharedBans = "fleet_shared_bans"
)

// NodeHeartbeat reports live health, capture/firewall state, and traffic rates
// for one Adarga VPS node connected to the Fleet Hub.
type NodeHeartbeat struct {
	Name               string    `json:"name"`
	HostIP             string    `json:"host_ip,omitempty"`
	Version            string    `json:"version"`
	FirewallBackend    string    `json:"firewall_backend"`
	CaptureMode        string    `json:"capture_mode"`
	EgressMode         string    `json:"egress_mode"`
	ObserveOnly        bool      `json:"observe_only"`
	ProtectionDisabled bool      `json:"protection_disabled"`
	IngressPPS         float64   `json:"ingress_pps"`
	IngressBPS         float64   `json:"ingress_bps"`
	EgressPPS          float64   `json:"egress_pps"`
	ActiveBans         int       `json:"active_bans"`
	UptimeSeconds      int64     `json:"uptime_seconds"`
	LastSeen           time.Time `json:"last_seen"`
	Online             bool      `json:"online"`
}

// SharedBan represents a TTL-bounded IP/prefix ban synchronized across the fleet.
// Every receiving node still enforces its own local firewall.Guard and whitelist.
type SharedBan struct {
	Prefix     netip.Prefix       `json:"prefix"`
	Direction  protocol.Direction `json:"direction"`
	Reason     string             `json:"reason"`
	SourceNode string             `json:"source_node"`
	CreatedAt  time.Time          `json:"created_at"`
	ExpiresAt  time.Time          `json:"expires_at"`
}

// NodeCommand represents an operator-initiated remote control action delivered
// to a specific node on its next heartbeat sync.
type NodeCommand struct {
	Action   string    `json:"action"` // "panic" or "resume"
	IssuedAt time.Time `json:"issued_at"`
	IssuedBy string    `json:"issued_by,omitempty"`
}

// SyncRequest is posted by each Adarga agent to the Fleet Hub on every sync tick.
type SyncRequest struct {
	Node      NodeHeartbeat `json:"node"`
	LocalBans []SharedBan   `json:"local_bans,omitempty"`
}

// SyncResponse is returned by the Fleet Hub with active fleet bans and any
// pending operator command for the requesting node.
type SyncResponse struct {
	Bans       []SharedBan  `json:"bans"`
	Command    *NodeCommand `json:"command,omitempty"`
	ServerTime time.Time    `json:"server_time"`
}

// Snapshot is the live read model served to the embedded SOC Web Dashboard.
type Snapshot struct {
	HubVersion string          `json:"hub_version"`
	ServerTime time.Time       `json:"server_time"`
	Nodes      []NodeHeartbeat `json:"nodes"`
	Bans       []SharedBan     `json:"bans"`
}
