// Package defaults is the sole home of initial compile-time tuning values used
// before Adarga has collected enough traffic data to adapt automatically.
// Every constant carries a rationale explaining why its initial value is safe.
package defaults

const (
	// MaxReputationEntries caps the in-memory LRU of proven-handshake IP reputations
	// (~8 MB worst-case) so long-running game/web hosts cannot exhaust RAM.
	MaxReputationEntries = 65536

	// MaxTalkersEntries caps the per-IP top-talkers LRU map in both XDP
	// (BPF_MAP_TYPE_LRU_HASH) and the AF_PACKET fallback so spoofed floods stay O(1) RAM.
	MaxTalkersEntries = 65536

	// MaxKeyedRateLimitEntries bounds per-IP token buckets in Go memory to prevent
	// spoofed-source floods from causing unbounded allocations.
	MaxKeyedRateLimitEntries = 32768

	// MaxFindingSources limits the top-N offending source IPs attached to any single
	// Finding or Discord embed, keeping alerts readable and memory bounded.
	MaxFindingSources = 25

	// MaxTimelineEntries caps the per-incident timeline length; consecutive identical
	// updates are compressed before eviction so long attacks remain compact.
	MaxTimelineEntries = 128

	// RawPacketRingCapacity bounds the in-memory forensic packet ring buffer
	// (~6 MB at typical packet sizes) used to dump the opening seconds of an attack.
	RawPacketRingCapacity = 4096

	// SampleRateLimitPerSec caps adaptive packet samples sent from capture to Go
	// detectors/signature extraction so multi-Mpps attacks cannot saturate Go channels.
	SampleRateLimitPerSec = 2000

	// SampleChannelBuffer decouples kernel ringbuf/AF_PACKET reading from userspace
	// consumers without risking large memory queues.
	SampleChannelBuffer = 512

	// ForensicsMaxDiskBytes caps total on-disk PCAP forensic storage (256 MiB)
	// before oldest captures are rotated out to protect small VPS root volumes.
	ForensicsMaxDiskBytes = 256 * 1024 * 1024

	// ForensicsMaxCaptureDurationSeconds limits each incident PCAP dump to the
	// opening 15 seconds, which is enough for signature analysis without filling disk.
	ForensicsMaxCaptureDurationSeconds = 15

	// StoreMaxSnapshots caps retained pre-migration bbolt backup snapshots on disk
	// so repeated upgrades cannot gradually exhaust small VPS root filesystems.
	StoreMaxSnapshots = 3

	// StoreSnapshotFreeSpaceMultiplier requires at least 2x the current database size
	// of free filesystem space before writing a pre-migration snapshot.
	StoreSnapshotFreeSpaceMultiplier = 2
)
