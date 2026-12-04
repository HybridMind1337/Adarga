package defaults

import "time"

const (
	// ProbeTimeout bounds active protocol probes (A2S_INFO, Minecraft, HTTP, SSH)
	// against local listeners so unresponsive services never stall discovery.
	ProbeTimeout = 1500 * time.Millisecond

	// ProbeRateLimitPerSec caps outbound active protocol probes to prevent local
	// bursts when many containers start simultaneously.
	ProbeRateLimitPerSec = 5

	// ProbeRateBurst allows probing a small initial batch of newly discovered
	// services immediately before pacing additional probes.
	ProbeRateBurst = 5

	// DiscoveryPollInterval is the fallback reconciliation interval for services,
	// routes, and listening sockets in addition to real-time netlink/docker events.
	DiscoveryPollInterval = 30 * time.Second

	// ConntrackPollInterval is the cadence for checking established TCP handshakes
	// and conntrack table utilization against nf_conntrack_max.
	ConntrackPollInterval = 5 * time.Second

	// ConntrackExhaustionRatio triggers a conntrack-exhaustion finding once the
	// kernel table exceeds 80% capacity.
	ConntrackExhaustionRatio = 0.80

	// HTTPClientTimeout bounds outbound requests (Discord webhooks, threat intel
	// feeds, signed release downloads) so hung peers never block workers.
	HTTPClientTimeout = 15 * time.Second

	// DockerSocketPath is the standard Linux Unix socket for read-only Docker and
	// Pterodactyl Wings container discovery.
	DockerSocketPath = "/var/run/docker.sock"

	// ControlSocketPath is the privileged Unix domain socket (0600, root, SO_PEERCRED
	// verified) used exclusively for all mutating control operations (ban, unban,
	// whitelist, panic, update) and CLI communication while the daemon is running.
	ControlSocketPath = "/run/adarga/adarga.sock"

	// ControlSocketDirMode restricts the runtime socket directory to root only.
	ControlSocketDirMode = 0o700

	// ControlSocketMode restricts the control Unix socket to owner read/write only.
	ControlSocketMode = 0o600

	// MetricsListenAddr binds strictly read-only Prometheus /metrics to loopback.
	// Mutating operations are never exposed over TCP.
	MetricsListenAddr = "127.0.0.1:9477"

	// RetryInitialDelay is the base exponential backoff interval for transient I/O
	// and webhook delivery retries.
	RetryInitialDelay = 1 * time.Second

	// RetryMaxDelay caps exponential backoff so critical notifications still recover
	// promptly after transient network outages.
	RetryMaxDelay = 60 * time.Second

	// RetryMaxAttempts bounds synchronous retry loops; critical Discord alerts fall
	// back to the persistent bbolt queue rather than being dropped.
	RetryMaxAttempts = 5

	// RetryJitterFraction randomizes backoff delays by +/-20% to prevent thundering
	// herds across fleets of VPS instances.
	RetryJitterFraction = 0.20

	// DefaultStorePath is the default location of Adarga's bbolt state database.
	DefaultStorePath = "/var/lib/adarga/adarga.db"

	// StoreOpenTimeout bounds how long bbolt waits for an exclusive file lock on
	// startup before failing fast with a clear diagnostic error.
	StoreOpenTimeout = 3 * time.Second

	// StoreFileMode restricts the bbolt database and pre-migration backups to owner
	// read/write only because they store whitelist and operational metadata.
	StoreFileMode = 0o600

	// StateDirMode restricts Adarga's data directory to owner access only.
	StateDirMode = 0o700

	// ShutdownGracePeriod bounds graceful drain of notifications, store flush, and
	// capture detachment on SIGTERM/SIGINT.
	ShutdownGracePeriod = 10 * time.Second
)
