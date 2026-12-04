# Adarga Architecture (v1 Blueprint)

Adarga is a self-contained, zero-config DDoS and abuse protection agent for Linux VPS hosts,
compiled as a single static binary (`CGO_ENABLED=0`) with embedded XDP/eBPF programs and
Discord alerting.

---

## 1. Directory Structure

```text
adarga/
├── cmd/adarga/                  # Thin entrypoint (main.go only)
├── bpf/                         # C XDP/eBPF programs + committed bpf2go wrappers & .o objects
├── internal/
│   ├── app/                     # Module wiring (DI), errgroup lifecycle, graceful shutdown
│   ├── api/                     # Privileged Unix socket (/run/adarga/adarga.sock, SO_PEERCRED) + read-only 127.0.0.1 /metrics
│   ├── capture/                 # Kernel-aggregated XDP + pure-Go TPACKET_V3 fallback
│   ├── cli/                     # Cobra CLI commands
│   ├── config/                  # Minimal runtime config (webhooks, optional keys/overrides)
│   ├── defaults/                # SOLE home of initial tuning constants (every value justified)
│   ├── detect/                  # Detector interface, typed Category, registry, Finding type
│   │   ├── host/                # Compromised-VPS checks (ports, users, cron, SUID, bins, CPU)
│   │   ├── log/                 # Log-based detectors (SSH brute force, web brute, L7 flood)
│   │   └── net/                 # L3/L4 & game detectors (volumetric, SYN/UDP/ICMP, A2S, scan)
│   ├── discovery/               # System, network, firewall, services, containers, logs, admin IP
│   │   └── probe/               # Active protocol probes: goldsrc, source, minecraft, http, ssh
│   ├── firewall/                # Backend interface, safety guard, nftables, iptables+ipset
│   ├── forensics/               # PCAP ring buffer dump (pcapgo), incident timeline, rotation
│   ├── incident/                # Incident domain model & state machine (open->active->mitigated->closed)
│   ├── intel/                   # Spamhaus DROP v4/v6 JSON, FireHOL L1, bogons, Tor exits, optional GeoIP/AbuseIPDB
│   ├── kit/                     # Shared domain-neutral building blocks (zero business logic):
│   │   ├── clock/               # Injectable wall & monotonic clock (CLOCK_MONOTONIC conversion)
│   │   ├── logx/                # Structured slog setup, redaction of secrets/webhooks
│   │   ├── lru/                 # Bounded-capacity LRU map for OOM-safe per-IP state
│   │   ├── netx/                # netip helpers, CIDR parsing, private/bogon classification
│   │   ├── ratelimit/           # Token-bucket and keyed rate limiters
│   │   ├── retry/               # Exponential backoff + jitter + Retry-After support
│   │   ├── ringbuf/             # Fixed-capacity generic ring buffer
│   │   └── stats/               # Median, MAD, EWMA, P² streaming quantiles (zero external deps)
│   ├── learn/                   # Per-service seasonal baseline (P²/MAD/EWMA), poisoning guard, reputation
│   ├── metrics/                 # Typed MetricID, rolling counters & aggregates
│   ├── notify/                  # Notifier interface, typed EventKind, ordered Fields, persistent queue
│   │   └── discord/             # Rich embeds, multi-channel routing, HTTP 429 compliance
│   ├── protocol/                # Typed Protocol/Transport IDs, wire-format constants & parsers
│   ├── respond/                 # Escalation ladder (0..5), ban-rate breaker, explainability ledger
│   ├── signature/               # Spoofed-flood fingerprint extraction -> offset+value+mask XDP rules
│   ├── store/                   # bbolt persistence, versioned schema, pre-migration snapshots, migrations
│   ├── updater/                 # stdlib + go-minisign self-update, downgrade protection, binary+DB rollback
│   └── whitelist/               # Protected whitelist (bart trie) with immutable system entries
├── deploy/                      # systemd unit, install.sh, logrotate config
├── build/                       # Reproducible Docker build & CI image (digest-pinned)
├── test/                        # Docker netns integration tests, pcap fixtures, safe test script
└── docs/                        # Architecture, operator runbook (EN), quickstart (BG)
```

### Approved Architectural Decisions

1. **Kernel-Aggregated Capture (XDP Ingress + TC Egress) & Zero-CGO Fallback**:
   - **Ingress (`XDP`)**: XDP is ingress-only. Discovery reports only whether XDP is a
     **candidate** (kernel `>= 5.8`, BPF syscall available, non-OpenVZ/LXC) — never guessing
     from NIC driver names. The final attachment mode (`native → generic → AF_PACKET`) is
     determined **once at startup** during real XDP attachment in Phase 4, never inside the
     periodic discovery loop (preventing NIC link resets on drivers such as `virtio_net`/`ixgbe`).
     Per-CPU BPF maps aggregate `pps/bps` by `(dst_port, proto, direction, tcp_flags)` in the
     kernel; a bounded `BPF_MAP_TYPE_LRU_HASH` tracks top talkers in the kernel; only adaptively
     sampled packet probes cross into Go via `BPF_MAP_TYPE_RINGBUF` with a hard samples/sec cap.
   - **Egress (`TC eBPF`)**: Outbound counters are collected by a dedicated TC egress eBPF
     program attached via **TCX** on Linux kernels `>= 6.6` and via **`clsact` qdisc + BPF filter
     over netlink** on older kernels. Discovery detects which TC egress hook is available at
     startup. Outbound blocking remains in `nftables`/`iptables`.
   - Generated `bpf2go` Go wrappers and `.o` objects are committed so `go build`/`go test` require
     no `clang` (`make bpf-check` verifies C-to-artifact parity in CI).
   - The AF_PACKET fallback is pure Go (`TPACKET_V3` over `golang.org/x/sys/unix`) implementing
     the exact same `capture.Source` contract (aggregating counters & bounded LRU top-talkers in
     Go, emitting adaptively sampled packets). `gopacket/layers` and `gopacket/pcapgo` are used
     solely for packet decoding and forensic PCAP writing. `CGO_ENABLED=0` is mandatory.
2. **Bounded Memory & Anti-OOM Guarantees**:
   - Reputation entries are created **only** after proven bidirectional communication:
     for **TCP**, exclusively from `conntrack` (`ESTABLISHED`/`ASSURED`) events via
     `ti-mo/conntrack`; for **GoldSrc/Source**, exclusively after a completed challenge exchange
     — never from single unverified packets. Spoofed UDP floods cannot allocate reputation state.
   - Every per-IP data structure across all packages uses a bounded LRU (`internal/kit/lru` in
     Go; `BPF_MAP_TYPE_LRU_HASH` in XDP) with ceilings defined in `internal/defaults/`.
   - `detect.Finding.Sources` is capped to top-N offenders (`defaults.MaxFindingSources`).
   - `incident.Timeline` has a hard entry ceiling (`defaults.MaxTimelineEntries`) with
     consecutive-duplicate update compression.
3. **Firewall Backends, Container-Safe Hooks, Kernel Allow Sets & SynProxy**:
   - **Why `PREROUTING` + `FORWARD` + `OUTPUT` (Docker / Pterodactyl correctness)**:
     Traffic destined for Docker/Pterodactyl containers traverses `PREROUTING (raw -300)` →
     `PREROUTING (DNAT -100)` → `FORWARD (filter 0)` and **never** enters `INPUT`. Outbound
     traffic from containers traverses `FORWARD (filter 0)` → `POSTROUTING` and **never** enters
     `OUTPUT`. Therefore both backends enforce rules on the exact netfilter hooks covering host
     AND container traffic:
     - **`nftables` (`table inet adarga`)**:
       - `adarga_prerouting` (`hook prerouting`, `priority raw -300`): pre-DNAT ingress filtering
         matching **host ports** (100% consistent with XDP) for both host services and containers.
       - `adarga_output` (`hook output`, `priority filter 0`) + `adarga_forward_out` (`hook forward`,
         `priority filter 0`): egress filtering for both host and containers.
       - `adarga_synproxy_in` (`hook input`, `priority filter 0`) + `adarga_synproxy_fwd`
         (`hook forward`, `priority filter 0`): two-stage TCP SYNPROXY for host and DNAT'd container
         ports (`raw PREROUTING` applies `ct notrack` to pre-DNAT TCP `SYN` on host `DstPort`;
         `INPUT`/`FORWARD` apply `synproxy` to `ct state invalid,untracked` on host `DstPort` or
         post-DNAT `ContainerPort`, followed by `ct state invalid drop`; requires sysctl
         `net.netfilter.nf_conntrack_tcp_loose=0`).
     - **`iptables` + `ipset`**:
       - `raw PREROUTING` → `ADARGA_RAW_IN` (pre-DNAT ingress drop, `hashlimit`, `CT --notrack`).
       - `filter FORWARD` → `ADARGA_FWD_OUT` (container egress drop + rate-limit) and
         `filter OUTPUT` → `ADARGA_OUT` (host egress drop + rate-limit).
       - `filter INPUT` → `ADARGA_SYNPROXY_IN` and `filter FORWARD` → `ADARGA_SYNPROXY_FWD`.
       - `iptables` pairs `coreos/go-iptables` with `ipset hash:net` (`timeout`) via
         `vishvananda/netlink`. Discovery verifies `ip_set` via a real netlink probe (create +
         delete temporary set) or `modules.dep` lookup (not `/proc/modules`). When neither backend
         is available, `FirewallNone` runs explicitly in **observe-and-alert mode** with a clear
         Discord warning (zero silent fallback).
   - **Kernel Whitelist Allow Sets (`adarga_allow_v4`, `adarga_allow_v6`)**:
     Every Adarga chain in both backends begins with allow-set bypass rules (`accept` in
     `table inet adarga`, `RETURN` in `iptables` sub-chains so foreign Docker/UFW chains still run)
     before any drop, rate-limit, or synproxy rule (`saddr` on ingress/synproxy chains; `daddr` on
     egress chains so a compromised container on a whitelisted Docker bridge is still blocked from
     reaching banned external destinations). Updated atomically (`FlushSet`+`Flush` in nftables,
     `IpsetSwap` in ipset) via `Backend.SyncWhitelist`.
   - **Startup Admin Validation & Stale Admin Lifecycle**:
     - Active admin SSH session requirement (`ValidateInstall`) applies **only** during initial
       installation.
     - Active SSH sessions (`SSH_CONNECTION`, parent `sshd` established TCP socket surviving
       `sudo env_reset`, `who`/`loginctl`) are persisted as `admin_session` entries in `bbolt` and
       have their `LastSeen` timestamp refreshed on every sighting. Historical auth-log IPs are
       never auto-whitelisted (presented only as Discord suggestions).
     - On normal daemon startup (including after reboot), Adarga loads persisted `admin_session`
       entries. If zero admin entries exist, Adarga **never refuses to start**: it enters
       `ObserveOnly` mode and emits a Discord warning until an admin IP is whitelisted.
     - `admin_session` entries unseen for longer than `defaults.AdminSessionStaleAfter` are
       proposed for removal via Discord and CLI confirmation (`adarga whitelist remove <ip>
       --confirm-admin`). The **last** remaining `admin_session` entry can never be removed.
   - **Persistent `panic` / `resume` State**:
     `adarga panic` (online or offline) flushes all Adarga-owned rules (`FlushOwned`) and writes a
     persistent `protection_disabled=true` flag in `bbolt` (`meta` bucket). Rules remain disabled
     across daemon restarts and reboots until explicit `adarga resume`. Both transitions emit
     Discord alerts.
   - **IPv6 `/64` Minimum & Non-Spoofed `/24` Consolidation**:
     Every IPv6 ban uses at least `/64` (`defaults.IPv6MinBanPrefixBits`). Consolidating multiple
     offending IPv4 `/32` hosts into a `/24` is permitted **only** when `Finding.Spoofed == false`,
     always passes through `firewall.Guard`, and falls back safely to individual `/32` rules if
     any whitelisted address lies inside the `/24`.
   - **Self-probe exclusion**: Active protocol probes run once per newly discovered service
     under a rate limit and short timeout; loopback probe traffic originating from Adarga itself
     is explicitly excluded from port-scan and anomaly detectors.
   - `Backend.Reconcile(ctx, desired)` synchronizes kernel state with persisted store state on
     startup without touching foreign rules.
4. **Monotonic XDP Expiry**:
   - XDP filters expire using `CLOCK_MONOTONIC` (`bpf_ktime_get_ns()`). Userspace explicitly
     converts TTL / wall-clock deadlines to monotonic nanoseconds via a unit-tested helper in
     `internal/kit/clock`. The XDP program ignores expired entries directly in-kernel (fail-open
     even if userspace hangs or crashes).
5. **Hierarchical Baseline & Bounded-Memory Quantiles (`learn` — P² Algorithm)**:
   - **Hierarchical seasonal fallback**: each `(service, metric)` maintains three tiers:
     `global` → `24 hourly slots` → `168 hour-of-week slots`. Queries automatically select the
     most granular tier whose `Confidence` meets the readiness threshold, ensuring fast warm-up
     on new installs and sharp weekly seasonality once matured.
   - **Streaming quantiles (P² — Jain & Chlamtac, 1985)** in `internal/kit/stats`:
     - **O(1) fixed memory** per quantile (5 markers per quantile; tracking p50/p95/p99 plus
       streaming MAD across 1 + 24 + 168 = 193 slots stays bounded and tiny per service).
     - **O(1) update latency**, zero heap allocations per observation, deterministic, trivial to
       serialize in bbolt, and zero external dependencies.
   - **Approximate streaming MAD**: computed as a second P² estimator over
     `|x - currentMedian|`. Documented explicitly as a streaming approximation and verified by
     unit tests against exact MAD on synthetic distributions. Paired with EWMA and poisoning
     guards.
6. **Read-Only Docker Client**:
   - Lightweight stdlib `net/http` client over `/var/run/docker.sock`. Strictly enforces `GET`-only
     requests in code and negotiates Docker Engine API version via `/version`.
7. **Threat Intel Feeds & Precedence**:
   - Spamhaus unified `drop_v4.json` and `drop_v6.json` feeds, FireHOL level1, bogons, and Tor
     exit list (flag only, never auto-banned on its own).
   - **Strict precedence (FireHOL level1 includes fullbogons / RFC1918)**:
     1. Whitelist + locally discovered networks (directly connected subnets, Docker bridges,
        private interfaces) **always** take precedence over threat intel and bogon filters.
     2. Bogon filtering is applied **strictly on the public interface**, never on directly
        connected subnets or container bridges.
8. **Local Control API Security Boundary & Single-Writer Store**:
   - All mutating operations (`ban`, `unban`, `whitelist`, `panic`, `update`) are served
     **exclusively** over `/run/adarga/adarga.sock` (`0600`, `root`) with kernel `SO_PEERCRED`
     verification (`uid == 0`).
   - Loopback TCP (`127.0.0.1:9477`) exposes **strictly read-only** Prometheus `/metrics`.
   - CLI commands never open bbolt directly while the daemon is running — they communicate over
     `/run/adarga/adarga.sock`. `store.Open` enforces a lock timeout (`ErrDatabaseLocked`) and
     verifies free disk space (`>= 2x DB size`) before creating pre-migration snapshots, pruning
     backups above `defaults.StoreMaxSnapshots`.
9. **Signed Self-Updates, Anti-Downgrade & Atomic Binary+DB Rollback**:
   - Pure stdlib atomic binary swap + SHA-256 + `github.com/jedisct1/go-minisign` (no
     `minio/selfupdate`). The minisign public key is embedded at compile time (trust anchor).
   - Signed release metadata includes the release semver; `updater.Apply` compares versions with
     `golang.org/x/mod/semver` and rejects any release `<= currentVersion` (downgrade protection;
     only explicit local `Rollback` restores the prior version).
   - Before every schema migration, `store` writes a verified pre-migration DB snapshot.
     `updater.Rollback` restores **both** the previous binary and the pre-migration DB snapshot
     if startup health checks fail under systemd.

---

## 2. Dependency DAG (Strictly Acyclic)

```text
defaults, kit/*, protocol
        │
        ├──▶ config
        ├──▶ store ──▶ whitelist
        ├──▶ discovery (+ probe)
        ├──▶ firewall (uses whitelist, protocol)
        ├──▶ capture (uses bpf, protocol, kit/clock, kit/lru) ──▶ metrics
        ├──▶ intel (uses store)
        ├──▶ learn (uses metrics, store, kit/stats, kit/lru)
        ├──▶ detect/{net,log,host} (uses metrics, learn, discovery, intel, protocol)
        ├──▶ incident (uses protocol, detect, kit/clock)
        ├──▶ signature (uses capture, protocol)
        ├──▶ forensics (uses capture, incident, store)
        ├──▶ notify (+ discord) (uses incident, store)
        ├──▶ respond (uses detect, incident, learn, signature, firewall, whitelist, forensics, notify, store)
        ├──▶ api (uses respond, incident, discovery, firewall, learn, forensics)
        ├──▶ updater (uses store)
        └──▶ app ──▶ cli ──▶ cmd/adarga
```

No package ever imports a layer above it. All runtime state lives inside structs constructed
and wired in `internal/app`; no mutable global state exists.

---

## 3. Core Interfaces & Registries

All extensible subsystems follow the **Factory Registry** pattern: each implementation lives in
its own file and registers a stateless constructor (`func(Deps) T`) via `Register(...)`.
At startup, `internal/app` instantiates all registered implementations with injected dependencies.

### 3.1 Typed Domain Identifiers (`internal/protocol`, `internal/metrics`, `internal/detect`, `internal/respond`, `internal/notify`)

Raw strings are banned for domain enums across interfaces. All protocol, transport, metric,
category, action, and event identifiers are strongly typed constants:

```go
// internal/protocol
type ID uint8

const (
    ProtocolUnknown ID = iota
    ProtocolGoldSrc
    ProtocolSource
    ProtocolMinecraft
    ProtocolHTTP
    ProtocolHTTPS
    ProtocolSSH
    ProtocolSMTP
)

type Transport uint8

const (
    TransportAny Transport = iota
    TransportTCP
    TransportUDP
    TransportICMP
)

type Direction uint8

const (
    DirectionIngress Direction = iota + 1
    DirectionEgress
)
```

```go
// internal/metrics
type MetricID uint8

const (
    MetricPPS MetricID = iota + 1
    MetricBPS
    MetricSYNPPS
    MetricUDPPPS
    MetricICMPPPS
    MetricGameQueryPPS
    MetricConntrackRatio
    MetricAuthFailRate
    MetricHTTPReqRate
)
```

### 3.2 Protocol Probes (`internal/discovery/probe`)

```go
type Result struct {
    Protocol   protocol.ID
    Confirmed  bool
    Banner     string
    Attributes map[string]string // e.g. server_name, version, game_dir
}

type Probe interface {
    Protocol() protocol.ID
    Transport() protocol.Transport
    Probe(ctx context.Context, addr netip.AddrPort) (Result, error)
}

type Factory func(deps Deps) Probe
```

### 3.3 Discovery & Read-Only Docker Client (`internal/discovery`)

```go
type ContainerInfo struct {
    ID       string
    Name     string
    Image    string
    Labels   map[string]string
    Ports    []PortBinding
    GameHint protocol.ID // inferred for Pterodactyl Wings / known game containers, then probed
}

// ContainerClient technically permits GET requests only (enforced in the HTTP RoundTripper).
type ContainerClient interface {
    NegotiateVersion(ctx context.Context) (string, error)
    ListContainers(ctx context.Context) ([]ContainerInfo, error)
    WatchEvents(ctx context.Context, out chan<- ContainerEvent) error
    Close() error
}

type Discoverer interface {
    Snapshot(ctx context.Context) (Inventory, error)
    Watch(ctx context.Context, updates chan<- InventoryDelta) error
}
```

### 3.4 Firewall Backends (`internal/firewall`)

```go
type Action uint8

const (
    ActionDrop Action = iota + 1
    ActionRateLimit
    ActionSynProxy
)

type Rule struct {
    ID        string
    Action    Action
    Direction protocol.Direction // DirectionIngress or DirectionEgress (supported in both backends)
    Prefix    netip.Prefix       // source IP/CIDR (ingress) or dst/src scope (egress)
    DstPort   uint16             // optional destination port scope
    Transport protocol.Transport // TransportTCP / TransportUDP / TransportICMP / TransportAny
    RatePPS   uint32             // used when Action == ActionRateLimit
    Burst     uint32
    TTL       time.Duration      // MANDATORY > 0; enforced by Guard & kernel timeout
    Reason    string
    CreatedAt time.Time
}

type Backend interface {
    Name() string
    Available(ctx context.Context) (bool, error) // checks nf_tables or iptables + ip_set kernel module
    EnsureBase(ctx context.Context) error
    Reconcile(ctx context.Context, desired []Rule) error // syncs kernel state <-> store on startup
    Apply(ctx context.Context, rule Rule) error
    Remove(ctx context.Context, ruleID string) error
    List(ctx context.Context) ([]Rule, error)
    FlushOwned(ctx context.Context) error // Used by `adarga panic` — NEVER touches foreign rules
    Close() error
}

type Factory func(deps Deps) Backend
```

> Every `Backend` is wrapped by `firewall.Guard`, which rejects any rule matching `whitelist`,
> any rule that could sever active SSH access, or any rule with `TTL <= 0` or `TTL > maxTTL`.

### 3.5 Kernel-Aggregated Packet Capture (`internal/capture`)

```go
type Mode uint8

const (
    ModeXDPNative Mode = iota + 1
    ModeXDPGeneric
    ModeAFPacketTPacketV3
)

type EgressMode uint8

const (
    EgressModeNone EgressMode = iota
    EgressModeTCX             // Linux kernels >= 6.6
    EgressModeTCClsact        // clsact qdisc + BPF filter via netlink (< 6.6)
    EgressModeAFPacket        // AF_PACKET fallback
)

// PortCounters is aggregated per-CPU in XDP (or in-process for AF_PACKET fallback).
type PortCounters struct {
    DstPort    uint16
    Transport  protocol.Transport
    Direction  protocol.Direction
    Packets    uint64
    Bytes      uint64
    SYNPackets uint64
    ACKPackets uint64
    RSTPackets uint64
    Dropped    uint64
}

// TalkerStats comes from a bounded kernel BPF_MAP_TYPE_LRU_HASH (or bounded Go LRU in fallback).
type TalkerStats struct {
    SrcIP      netip.Addr
    DstPort    uint16
    Transport  protocol.Transport
    Direction  protocol.Direction
    Packets    uint64
    Bytes      uint64
    SYNPackets uint64
}

// PacketSample is emitted via BPF ring buffer under adaptive sampling with a hard samples/sec cap.
type PacketSample struct {
    Timestamp   time.Time
    SrcIP       netip.Addr
    DstIP       netip.Addr
    SrcPort     uint16
    DstPort     uint16
    Transport   protocol.Transport
    Direction   protocol.Direction
    Length      uint16
    TTL         uint8
    TCPFlags    uint8
    Payload     [64]byte
    PayloadLen  uint8
}

// PayloadMatch matches bytes at an arbitrary L4 payload offset using (payload[off+i] & mask[i]) == (value[i] & mask[i]).
type PayloadMatch struct {
    Offset uint16   // bounded for BPF verifier safety
    Length uint8    // 0 = unused, 1..16 bytes
    Value  [16]byte
    Mask   [16]byte
}

// XDPFilter is enforced directly in XDP; ExpiresMonoNS uses CLOCK_MONOTONIC (bpf_ktime_get_ns).
type XDPFilter struct {
    ID            string
    DstPort       uint16
    Transport     protocol.Transport
    MinLen        uint16
    MaxLen        uint16
    TTL           uint8 // 0 = wildcard
    SrcPortMin    uint16
    SrcPortMax    uint16
    Matches       [2]PayloadMatch // up to 2 offset+value+mask clauses
    MatchCount    uint8
    Duration      time.Duration // converted explicitly to ExpiresMonoNS via clock.MonotonicDeadlineNS
    ExpiresMonoNS uint64        // kernel XDP program ignores entries once bpf_ktime_get_ns() > ExpiresMonoNS
}

type Source interface {
    Mode() Mode
    Counters(ctx context.Context) ([]PortCounters, error)
    TopTalkers(ctx context.Context, limit int) ([]TalkerStats, error)
    Samples(ctx context.Context, out chan<- PacketSample) error
    ApplyXDPFilter(ctx context.Context, filter XDPFilter) error
    RemoveXDPFilter(ctx context.Context, id string) error
    RawRingSnapshot(window time.Duration) ([]RawPacket, error)
    Stats() CaptureStats
    Close() error
}
```

### 3.6 Learning Engine (`internal/learn`)

```go
type BaselineTier uint8

const (
    TierGlobal BaselineTier = iota + 1 // Fallback while hourly/weekly slots warm up
    TierHourly                         // 24 hour-of-day slots
    TierWeekly                         // 168 hour-of-week slots (highest granularity)
)

type Baseline struct {
    ServiceID  string
    Metric     metrics.MetricID
    Tier       BaselineTier // selected most-granular tier meeting confidence threshold
    Median     float64      // P² p50
    P95        float64      // P² p95
    P99        float64      // P² p99
    MAD        float64      // streaming P² approximation over |x - currentMedian|
    EWMA       float64
    Samples    uint64
    Confidence float64 // 0.0..1.0; drives automatic gradual activation
}

// Reputation entries are ONLY created after proven bidirectional communication:
// TCP exclusively via conntrack (ESTABLISHED/ASSURED) through ti-mo/conntrack;
// GoldSrc/Source exclusively after a completed challenge exchange — never from single packets.
// Stored in a bounded LRU map (defaults.MaxReputationEntries).
type Reputation struct {
    IP           netip.Addr
    TrustScore   float64
    FirstSeen    time.Time
    LastSeen     time.Time
    OffenseCount uint32
    ProvenPlayer bool
}

type Engine interface {
    Observe(serviceID string, metric metrics.MetricID, value float64, at time.Time, underAttack bool)
    Baseline(serviceID string, metric metrics.MetricID, at time.Time) (Baseline, bool)
    Reputation(ip netip.Addr) (Reputation, bool)
    RecordHandshake(ip netip.Addr, serviceID string, proto protocol.ID, at time.Time)
    RecordOffense(ip netip.Addr, at time.Time)
    Readiness(serviceID string) float64
}
```

### 3.7 Detectors (`internal/detect`)

```go
type Severity uint8

const (
    SeverityInfo Severity = iota + 1
    SeverityWarning
    SeverityCritical
)

type Category uint8

const (
    CategoryVolumetric Category = iota + 1
    CategorySYNFlood
    CategoryUDPFlood
    CategoryICMPFlood
    CategoryGameQuery
    CategoryConntrack
    CategoryPortScan
    CategorySSHBrute
    CategoryWebBrute
    CategoryL7Flood
    CategoryEgressAbuse
    CategoryHostCompromise
)

type Evidence struct {
    Metric      metrics.MetricID
    Observed    float64
    Baseline    float64
    BaselineMAD float64
    Threshold   float64
    Confidence  float64
    Summary     string
}

type Finding struct {
    Detector  string
    Category  Category
    Severity  Severity
    ServiceID string
    DstPort   uint16
    Transport protocol.Transport
    Direction protocol.Direction
    Sources   []netip.Addr // bounded top-N (defaults.MaxFindingSources)
    Spoofed   bool
    Evidence  Evidence
    Timestamp time.Time
}

type Detector interface {
    Name() string
    Category() Category
    Evaluate(ctx context.Context, snap Snapshot) ([]Finding, error)
}

type Factory func(deps Deps) Detector
```

### 3.8 Incident State Machine (`internal/incident`)

```go
type State uint8

const (
    StateOpen      State = iota + 1 // Initial anomaly detected
    StateActive                     // Confirmed ongoing attack / escalation active
    StateMitigated                  // Traffic stabilized under active protections
    StateClosed                     // Attack ended, summary finalized
)

type TimelineEntry struct {
    At      time.Time
    LastAt  time.Time // populated when consecutive identical updates are compressed
    Count   uint32    // >= 1; incremented on consecutive identical updates
    State   State
    Actor   string // detector / respond / signature / forensics / operator
    Summary string
}

type Stats struct {
    PeakPPS       uint64
    PeakBPS       uint64
    BlockedCount  uint64
    Signatures    []string
    TimeToDetect  time.Duration
    TimeToMitigate time.Duration
}

type Incident struct {
    ID        string
    State     State
    Category  detect.Category
    Severity  detect.Severity
    ServiceID string
    DstPort   uint16
    Transport protocol.Transport
    Direction protocol.Direction
    OpenedAt  time.Time
    UpdatedAt time.Time
    ClosedAt  time.Time
    Stats     Stats
    Timeline  []TimelineEntry
}

// Transition validates allowed transitions: open -> active -> mitigated -> closed
// (and open -> closed for brief false-alarm/self-resolved spikes, active -> closed).
func (inc *Incident) Transition(next State, at time.Time, actor, summary string) error
```

### 3.9 Attack Signature Extraction (`internal/signature`)

```go
type Extractor interface {
    Extract(
        attack []capture.PacketSample,
        baseline []capture.PacketSample,
        dstPort uint16,
        transport protocol.Transport,
    ) (capture.XDPFilter, bool)
}
```

### 3.10 Response & Escalation (`internal/respond`)

```go
type Level uint8

const (
    LevelObserve      Level = 0 // Log & learn only
    LevelRateLimit    Level = 1 // Per-IP or per-port rate limit
    LevelTempBan      Level = 2 // Short kernel-TTL ban
    LevelLongBan      Level = 3 // Extended ban for repeat offenders
    LevelShield       Level = 4 // Port-scoped aggressive rules + XDP signature + proven-player priority
    LevelOverCapacity Level = 5 // Uplink saturated: alert + upstream mitigation guidance
)

type ActionKind uint8

const (
    ActionObserve ActionKind = iota + 1
    ActionRateLimit
    ActionTempBan
    ActionLongBan
    ActionShieldMode
    ActionSynProxy
    ActionXDPFilter
    ActionOverCapacityAlert
)

type Decision struct {
    ID         string
    IncidentID string
    Level      Level
    Detector   string
    Evidence   detect.Evidence
    Actions    []ActionKind
    ExpiresAt  time.Time
    Timestamp  time.Time
}

type Coordinator interface {
    Handle(ctx context.Context, findings []detect.Finding) ([]Decision, error)
    ManualBan(ctx context.Context, prefix netip.Prefix, dir protocol.Direction, ttl time.Duration, reason string) error
    ManualUnban(ctx context.Context, prefix netip.Prefix) error
    Panic(ctx context.Context) error
}
```

### 3.11 Threat Intelligence (`internal/intel`)

```go
type FeedID uint8

const (
    FeedSpamhausDropV4 FeedID = iota + 1
    FeedSpamhausDropV6
    FeedFireHOLLevel1
    FeedBogonV4
    FeedBogonV6
    FeedTorExits
)

type Match struct {
    Matched bool
    Feeds   []FeedID
    TorExit bool // flag only, never auto-banned on its own
    ASN     uint32
    ASOrg   string
    Country string
}

type Lookup interface {
    Check(ip netip.Addr) Match
    Refresh(ctx context.Context) error
}
```

### 3.12 Notifiers (`internal/notify`)

```go
type Channel uint8

const (
    ChannelCritical Channel = iota + 1
    ChannelWarning
    ChannelInfo
)

type EventKind uint8

const (
    EventIncidentOpen EventKind = iota + 1
    EventIncidentUpdate
    EventIncidentMitigated
    EventIncidentClosed
    EventBanSummary
    EventStartup
    EventDiscoverySummary
    EventShutdown
    EventUpdate
    EventDailyReport
    EventKernelWarning
)

// Field preserves deterministic embed ordering and inline layout.
type Field struct {
    Name   string
    Value  string
    Inline bool
}

type Event struct {
    ID         string
    Channel    Channel
    Kind       EventKind
    Title      string
    Fields     []Field
    OccurredAt time.Time
}

type Notifier interface {
    Name() string
    Send(ctx context.Context, event Event) error
    Test(ctx context.Context, channel Channel) error
}

type Factory func(deps Deps) Notifier
```

### 3.13 Versioned Store (`internal/store`)

```go
type Migration struct {
    Version     uint32
    Description string
    Up          func(tx *bbolt.Tx) error
}

type SnapshotInfo struct {
    Path        string
    FromVersion uint32
    ToVersion   uint32
    CreatedAt   time.Time
}
```

Every schema change increments `CurrentVersion` and appends a pure forward migration.
Before applying any migration, `store.Open` writes a consistent backup copy of the database file
and records `SnapshotInfo` so upgrades preserve learned baselines and rollbacks can restore the
exact pre-migration state.

### 3.14 Signed Self-Updater (`internal/updater`)

```go
// SignedManifest is covered in full by the minisign signature; Version prevents downgrade attacks.
type SignedManifest struct {
    Version     string            `json:"version"`      // strict semver; Apply rejects <= current
    PublishedAt time.Time         `json:"published_at"`
    Checksums   map[string]string `json:"checksums"`    // "<os>-<arch>" -> hex SHA-256
}

type Release struct {
    Manifest     SignedManifest
    BinaryURL    string
    ManifestURL  string
    SignatureURL string
}

type Updater interface {
    Check(ctx context.Context) (Release, bool, error)
    Apply(ctx context.Context, rel Release) error // rejects non-newer versions
    Rollback(ctx context.Context) error           // restores previous binary AND pre-migration DB snapshot
}
```

#### Minisign Public Key Rotation Procedure

Because the release public key is embedded at build time (trust anchor), key rotation follows a
two-release bridge so deployed agents never lose the ability to verify future releases:

1. **Generate next keypair** offline on an air-gapped signing host (`minisign -G`).
2. **Bridge release (`vX.Y.Z`)**: Embed **both** `PrimaryPublicKey` (current) and
   `NextPublicKey` (new) in `internal/updater`, and sign `vX.Y.Z` with the **current** key.
   Existing agents verify `vX.Y.Z` with the current key and upgrade.
3. **Cutover release (`vX.Y+1.0`)**: Promote the new key to `PrimaryPublicKey`, clear the old
   key, and sign `vX.Y+1.0` with the **new** key. Agents on `vX.Y.Z` verify it via `NextPublicKey`
   and transition cleanly.
4. **Emergency compromise**: Revoke the compromised key immediately, publish a signed advisory,
   and distribute the replacement binary via `install.sh` pinned to the new key fingerprint.

---

## 4. Safety Invariants (Defense-in-Depth)

| # | Invariant | Enforcement Point |
|---|-----------|-------------------|
| 1 | Whitelist (admin, gateway, DNS, localhost, host IPs) is never banned | Validated at startup; enforced in **both** `respond` and `firewall.Guard` |
| 2 | Never lock operator out of SSH | `firewall.Guard` blocks port-wide drops/blocks on detected SSH ports and always exempts admin IPs |
| 3 | Every ban/rule has a kernel-enforced TTL (fail-open) | `nftables` set timeout; `iptables` + `ipset timeout` (with explicit `ip_set` module check); XDP `CLOCK_MONOTONIC` expiry |
| 4 | Ban-rate circuit breaker & bounded memory | `respond` caps bans/window; bounded LRU on all per-IP maps; reputation only on completed handshakes |
| 5 | Instant emergency rollback (`adarga panic`) | `firewall.FlushOwned` + XDP detach, usable offline directly from CLI even if daemon is dead |
| 6 | Full explainability | Every `respond.Decision` persists detector, observed value, baseline, MAD, confidence, and typed actions |
| 7 | Zero interference with foreign rules | Dedicated `inet adarga` nftables table / `ADARGA_IN` & `ADARGA_OUT` iptables chains + `adarga_*` ipsets only |

---

## 5. v2 Extensibility Seams

- **Central hub & dashboard**: `api` exposes structured read/write contracts and `notify.Notifier`
  can register an event-stream sink without changing detection or response logic.
- **Hypervisor layer**: `firewall.Backend` and `capture.Source` are pluggable interfaces; a host-level
  bridge/veth backend fits without touching `detect`, `learn`, or `respond`.
- **Discord bot commands**: `cli` and `api` share the same control operations (`status`, `ban`,
  `unban`, `whitelist`, `panic`).
- **XDP A2S response cache**: `bpf/` programs share map definitions with `internal/capture`; adding
  an A2S cache map and TX bounce path extends the existing XDP pipeline cleanly.
