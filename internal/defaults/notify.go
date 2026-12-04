package defaults

import "time"

const (
	// NotifyQueueCapacity bounds the in-memory notification queue for non-critical
	// warning/info alerts so sustained webhook outages cannot cause unbounded memory growth.
	NotifyQueueCapacity = 512

	// NotifyMaxPersistedCritical caps persisted critical events in bbolt so a
	// weeks-long Discord outage cannot fill the disk.
	NotifyMaxPersistedCritical = 2048

	// NotifyBanBatchWindow is the aggregation window over which multiple individual
	// ban actions are collapsed into a single summarized Discord embed.
	NotifyBanBatchWindow = 10 * time.Second

	// NotifyBanBatchMaxItems flushes an aggregated ban summary immediately once
	// this many bans accumulate inside NotifyBanBatchWindow.
	NotifyBanBatchMaxItems = 250

	// NotifyDedupeWindow suppresses duplicate non-critical events sharing the same
	// dedupe key while incrementing their suppressed counter.
	NotifyDedupeWindow = 60 * time.Second

	// NotifyIncidentUpdateInterval paces periodic in-progress incident updates to
	// avoid noisy Discord timelines during long attacks.
	NotifyIncidentUpdateInterval = 2 * time.Minute

	// NotifyDrainInterval is the polling cadence used by the persistent critical
	// queue worker to retry undelivered events after transient network outages.
	NotifyDrainInterval = 5 * time.Second

	// NotifyMaxBatchSampleTargets limits how many sample IPs/CIDRs are listed inline
	// inside an aggregated ban summary embed.
	NotifyMaxBatchSampleTargets = 10

	// Discord embed color palette (24-bit RGB integers per Discord Webhook API).
	DiscordColorCritical = 0xDC2626 // Red-600
	DiscordColorWarning  = 0xF59E0B // Amber-500
	DiscordColorInfo     = 0x2563EB // Blue-600
	DiscordColorResolved = 0x16A34A // Green-600

	// Discord API hard payload limits enforced before serialization to prevent HTTP 400.
	DiscordMaxTitleLen      = 256
	DiscordMaxFieldNameLen  = 256
	DiscordMaxFieldValueLen = 1024
	DiscordMaxFields        = 25

	// Discord Components V2 message flag (1 << 15) and component type identifiers.
	DiscordFlagIsComponentsV2    = 1 << 15
	DiscordComponentTextDisplay  = 10
	DiscordComponentSeparator    = 14
	DiscordComponentContainer    = 17
	DiscordSeparatorSpacingSmall = 1
	DiscordMaxTextDisplayLen     = 3800
)
