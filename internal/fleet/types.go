// Package fleet implements Adarga's optional Multi-VPS Fleet Hub server,
// embedded Next.js SOC Web Dashboard, and agent synchronization client
// for cross-node threat sharing, fleet whitelist sync, dead man's switch
// monitoring, and fleet-wide operator visibility.
package fleet

import (
	"net/netip"
	"time"

	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
)

const (
	// DefaultHubListenAddr is the default HTTP listen address for `adarga hub`.
	DefaultHubListenAddr = "0.0.0.0:9478"
	// DefaultSyncInterval is how often an Adarga agent syncs with the Fleet Hub.
	DefaultSyncInterval = 15 * time.Second
	// DefaultNodeStaleAfter marks a node offline after missing heartbeats.
	DefaultNodeStaleAfter = 45 * time.Second
	// DefaultMonitorInterval is how often the Hub checks for newly offline nodes.
	DefaultMonitorInterval = 10 * time.Second
	// DefaultFleetBanTTL is the fallback TTL for operator-created fleet bans.
	DefaultFleetBanTTL = 30 * time.Minute
	// MaxFleetBans bounds active fleet-wide ban entries in memory and storage.
	MaxFleetBans = 10000
	// MaxFleetNodes bounds registered VPS nodes tracked by a single Hub.
	MaxFleetNodes = 512
	// MaxFleetIncidents bounds recent incidents retained in memory by the Hub.
	MaxFleetIncidents = 200
	// MaxFleetWhitelist bounds global fleet whitelist prefixes.
	MaxFleetWhitelist = 2048
	// MaxAuditEntries bounds persisted operator & health audit trail entries.
	MaxAuditEntries = 250
	// MaxBulkBanEntries caps prefixes accepted in a single bulk-ban API request.
	MaxBulkBanEntries = 256
	// MaxHistorySamples bounds persisted fleet aggregate telemetry points in bbolt.
	MaxHistorySamples = 360
	// MaxHubPCAPs bounds forensic PCAP captures retained on the Hub for SOC download.
	MaxHubPCAPs = 16
	// MaxHubPCAPBytes caps each uploaded PCAP capture at 2 MiB to bound Hub RAM.
	MaxHubPCAPBytes = 2 * 1024 * 1024
	// MaxSSEClients caps concurrent SSE dashboard streams on a single Hub.
	MaxSSEClients = 64
	// MaxSyncBodyBytes limits HTTP JSON request payload sizes on the Hub API.
	MaxSyncBodyBytes = 512 * 1024
	// MaxHubHeaderBytes limits HTTP header size on the Hub server.
	MaxHubHeaderBytes = 64 * 1024
	// HubIdleTimeout bounds idle HTTP keep-alive connections on the Hub.
	HubIdleTimeout = 60 * time.Second
	// FleetReasonPrefix tags locally applied fleet bans/whitelist so nodes never echo them back.
	FleetReasonPrefix = "fleet:"
	// RoleAdmin grants full read/write fleet control plane permissions.
	RoleAdmin = "admin"
	// RoleViewer grants strictly read-only dashboard access.
	RoleViewer = "viewer"

	// MetaKeySharedBans is the bbolt meta key persisting active fleet bans.
	MetaKeySharedBans = "fleet_shared_bans"
	// MetaKeyWhitelist is the bbolt meta key persisting fleet-wide whitelist entries.
	MetaKeyWhitelist = "fleet_whitelist"
	// MetaKeyAuditLog is the bbolt meta key persisting operator & health audit events.
	MetaKeyAuditLog = "fleet_audit_log"
	// MetaKeyIncidents is the bbolt meta key persisting recent fleet incidents.
	MetaKeyIncidents = "fleet_incidents"
	// MetaKeyHistory is the bbolt meta key persisting aggregate fleet telemetry samples.
	MetaKeyHistory = "fleet_history"
	// MetaKeyGeoShield is the bbolt meta key persisting active GeoIP/ASN emergency policy.
	MetaKeyGeoShield = "fleet_geoshield"
)

// NodeService summarizes a discovered listening service or container on a VPS node.
type NodeService struct {
	ID        string `json:"id"`
	Port      uint16 `json:"port"`
	Transport string `json:"transport"`
	Protocol  string `json:"protocol"`
	Process   string `json:"process,omitempty"`
	Container string `json:"container,omitempty"`
	Confirmed bool   `json:"confirmed"`
}

// NodeWorkload reports how many game servers Adarga auto-discovered on a VPS,
// dynamically scaled PPS protection floors, and autonomous self-learning state.
type NodeWorkload struct {
	GameServers             int            `json:"game_servers"`
	ByProtocol              map[string]int `json:"by_protocol,omitempty"`
	VolumetricFloorPPS      float64        `json:"volumetric_floor_pps"`
	EgressFloorPPS          float64        `json:"egress_floor_pps"`
	ProtectedPorts          int            `json:"protected_ports"`
	ProtectedPlayers        int            `json:"protected_players"`
	SubnetExpansionDisabled bool           `json:"subnet_expansion_disabled"`
	BaselineReadinessPct    int            `json:"baseline_readiness_pct,omitempty"`
	TrustedRegulars         int            `json:"trusted_regulars,omitempty"`
	OutboundPeers           int            `json:"outbound_peers,omitempty"`
	WarmupPorts             []uint16       `json:"warmup_ports,omitempty"`
	AutoTuneAdjustments     int            `json:"auto_tune_adjustments,omitempty"`
}

// NodeHeartbeat reports live health, capture/firewall state, discovered services,
// auto-scaled workload floors, and traffic rates for one Adarga VPS node.
type NodeHeartbeat struct {
	Name                 string        `json:"name"`
	Group                string        `json:"group,omitempty"`
	HostIP               string        `json:"host_ip,omitempty"`
	Version              string        `json:"version"`
	FirewallBackend      string        `json:"firewall_backend"`
	CaptureMode          string        `json:"capture_mode"`
	EgressMode           string        `json:"egress_mode"`
	ObserveOnly          bool          `json:"observe_only"`
	ProtectionDisabled   bool          `json:"protection_disabled"`
	IngressPPS           float64       `json:"ingress_pps"`
	IngressBPS           float64       `json:"ingress_bps"`
	EgressPPS            float64       `json:"egress_pps"`
	DroppedPPS           float64       `json:"dropped_pps"`
	ActiveBans           int           `json:"active_bans"`
	ActiveXDPFilters     int           `json:"active_xdp_filters"`
	ConntrackUtilization float64       `json:"conntrack_utilization"`
	UptimeSeconds        int64         `json:"uptime_seconds"`
	Services             []NodeService `json:"services,omitempty"`
	Workload             *NodeWorkload `json:"workload,omitempty"`
	RecentPCAPs          []PCAPMeta    `json:"recent_pcaps,omitempty"`
	LastSeen             time.Time     `json:"last_seen"`
	Online               bool          `json:"online"`
}

// TelemetrySample stores one persisted aggregate fleet PPS/BPS point for SOC charts.
type TelemetrySample struct {
	Timestamp time.Time `json:"timestamp"`
	IngressPS float64   `json:"ingress_pps"`
	IngressBS float64   `json:"ingress_bps"`
	EgressPPS float64   `json:"egress_pps"`
	DroppedPS float64   `json:"dropped_pps"`
	NodesUp   int       `json:"nodes_online"`
}

// PCAPMeta describes a forensic PCAP capture available for download from the Hub.
type PCAPMeta struct {
	ID        string    `json:"id"`
	NodeName  string    `json:"node_name"`
	Filename  string    `json:"filename"`
	SizeBytes int       `json:"size_bytes"`
	CreatedAt time.Time `json:"created_at"`
}

// SharedBan represents a TTL-bounded IP/prefix ban synchronized across the fleet.
// Every receiving node still enforces its own local firewall.Guard and whitelist.
type SharedBan struct {
	Prefix     netip.Prefix       `json:"prefix"`
	Direction  protocol.Direction `json:"direction"`
	Reason     string             `json:"reason"`
	SourceNode string             `json:"source_node"`
	Country    string             `json:"country,omitempty"`
	ASN        uint32             `json:"asn,omitempty"`
	ASOrg      string             `json:"as_org,omitempty"`
	CreatedAt  time.Time          `json:"created_at"`
	ExpiresAt  time.Time          `json:"expires_at"`
}

// SharedIncident carries an explainable attack/mitigation record from a VPS node
// into the central Fleet SOC Incident Timeline.
type SharedIncident struct {
	ID          string    `json:"id"`
	NodeName    string    `json:"node_name"`
	Detector    string    `json:"detector"`
	Category    string    `json:"category"`
	Severity    string    `json:"severity"`
	ServiceID   string    `json:"service_id,omitempty"`
	DstPort     uint16    `json:"dst_port,omitempty"`
	Observed    float64   `json:"observed"`
	Baseline    float64   `json:"baseline"`
	BaselineMAD float64   `json:"baseline_mad"`
	Threshold   float64   `json:"threshold"`
	Confidence  float64   `json:"confidence"`
	Summary     string    `json:"summary"`
	TopSources  []string  `json:"top_sources,omitempty"`
	Country     string    `json:"country,omitempty"`
	ASN         uint32    `json:"asn,omitempty"`
	ASOrg       string    `json:"as_org,omitempty"`
	StartedAt   time.Time `json:"started_at"`
}

// WhitelistEntry represents a fleet-wide protected IP/CIDR synchronized to all VPS nodes
// (each node merges it alongside its own immutable local admin SSH and loopback entries).
type WhitelistEntry struct {
	Prefix  netip.Prefix `json:"prefix"`
	Reason  string       `json:"reason"`
	AddedBy string       `json:"added_by"`
	AddedAt time.Time    `json:"added_at"`
}

// AuditEntry records an operator action or Hub Dead Man's Switch state transition.
type AuditEntry struct {
	ID        string    `json:"id"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Actor     string    `json:"actor"`
	Detail    string    `json:"detail"`
	Timestamp time.Time `json:"timestamp"`
}

// NodeCommand represents an operator-initiated remote control action delivered
// to a specific node on its next heartbeat sync.
type NodeCommand struct {
	Action   string    `json:"action"` // "panic", "resume", "notify_test", "update"
	IssuedAt time.Time `json:"issued_at"`
	IssuedBy string    `json:"issued_by,omitempty"`
}

// SyncRequest is posted by each Adarga agent to the Fleet Hub on every sync tick.
type SyncRequest struct {
	Node            NodeHeartbeat    `json:"node"`
	LocalBans       []SharedBan      `json:"local_bans,omitempty"`
	RecentIncidents []SharedIncident `json:"recent_incidents,omitempty"`
}

// SyncResponse is returned by the Fleet Hub with active fleet bans, fleet whitelist,
// active fail-open GeoIP/ASN emergency shield, and any pending operator command.
type SyncResponse struct {
	Bans       []SharedBan              `json:"bans"`
	Whitelist  []WhitelistEntry         `json:"whitelist,omitempty"`
	GeoShield  *respond.GeoShieldPolicy `json:"geo_shield,omitempty"`
	Command    *NodeCommand             `json:"command,omitempty"`
	ServerTime time.Time                `json:"server_time"`
}

// TenantViewer defines a strictly read-only dashboard token scoped to a single
// node group/tenant/location (e.g. "clientA:BG-Sofia:secret").
type TenantViewer struct {
	Actor string
	Group string
	Token string
}

// Snapshot is the live read model served to the embedded SOC Web Dashboard.
type Snapshot struct {
	HubVersion   string                  `json:"hub_version"`
	Role         string                  `json:"role"`
	Actor        string                  `json:"actor,omitempty"`
	ScopeGroup   string                  `json:"scope_group,omitempty"`
	GeoIPEnabled bool                    `json:"geoip_enabled"`
	GeoShield    respond.GeoShieldPolicy `json:"geo_shield"`
	ServerTime   time.Time               `json:"server_time"`
	Nodes        []NodeHeartbeat         `json:"nodes"`
	Bans         []SharedBan             `json:"bans"`
	Incidents    []SharedIncident        `json:"incidents"`
	Whitelist    []WhitelistEntry        `json:"whitelist"`
	Audit        []AuditEntry            `json:"audit"`
	History      []TelemetrySample       `json:"history,omitempty"`
	PCAPs        []PCAPMeta              `json:"pcaps,omitempty"`
}
