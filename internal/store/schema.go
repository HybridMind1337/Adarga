// Package store provides versioned bbolt persistence with transactional forward
// migrations and automatic pre-migration database snapshots for safe rollbacks.
package store

import (
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	// CurrentSchemaVersion is the latest schema version understood by this build.
	CurrentSchemaVersion uint32 = 1

	metaKeySchemaVersion  = "schema_version"
	metaKeyLatestSnapshot = "latest_snapshot"
)

// Core bbolt bucket names created by schema v1.
const (
	BucketMeta        = "meta"
	BucketBaselines   = "baselines"
	BucketReputation  = "reputation"
	BucketWhitelist   = "whitelist"
	BucketBans        = "bans"
	BucketIncidents   = "incidents"
	BucketDecisions   = "decisions"
	BucketNotifyQueue = "notify_queue"
	BucketIntelCache  = "intel_cache"
)

var (
	// ErrNotFound is returned when a requested bucket or key does not exist.
	ErrNotFound = errors.New("store: key not found")
	// ErrSchemaTooNew is returned when the on-disk DB version exceeds the binary's supported schema.
	ErrSchemaTooNew = errors.New("store: database schema version is newer than this binary")
	// ErrInvalidMigrations is returned when registered migrations are unordered or duplicated.
	ErrInvalidMigrations = errors.New("store: invalid migration sequence")
	// ErrEmptyPath is returned when an empty database or snapshot path is provided.
	ErrEmptyPath = errors.New("store: path must not be empty")
	// ErrDatabaseLocked is returned when another process holds the bbolt file lock past StoreOpenTimeout.
	ErrDatabaseLocked = errors.New("store: database is locked by another process (use the control socket while daemon is running)")
	// ErrInsufficientDiskSpace is returned when available disk space is too low to safely snapshot before migration.
	ErrInsufficientDiskSpace = errors.New("store: insufficient free disk space for pre-migration snapshot")
)

// Migration defines a single forward schema migration step.
type Migration struct {
	Version     uint32
	Description string
	Up          func(tx *bolt.Tx) error
}

// SnapshotInfo records the location and metadata of a pre-migration database backup
// so updater.Rollback can restore both the previous binary and the matching DB state.
type SnapshotInfo struct {
	Path        string    `json:"path"`
	FromVersion uint32    `json:"from_version"`
	ToVersion   uint32    `json:"to_version"`
	CreatedAt   time.Time `json:"created_at"`
}

// DefaultMigrations returns the ordered built-in schema migrations for Adarga.
func DefaultMigrations() []Migration {
	return []Migration{
		{
			Version:     CurrentSchemaVersion,
			Description: "initialize core v1 buckets",
			Up:          migrateV1,
		},
	}
}

func migrateV1(tx *bolt.Tx) error {
	buckets := []string{
		BucketMeta,
		BucketBaselines,
		BucketReputation,
		BucketWhitelist,
		BucketBans,
		BucketIncidents,
		BucketDecisions,
		BucketNotifyQueue,
		BucketIntelCache,
	}

	for _, name := range buckets {
		if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
			return fmt.Errorf("create bucket %q: %w", name, err)
		}
	}

	return nil
}
