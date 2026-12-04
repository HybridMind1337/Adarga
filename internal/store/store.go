package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
)

// Options configures how a Store is opened and migrated.
type Options struct {
	Clock         clock.Clock
	Migrations    []Migration // nil uses DefaultMigrations()
	OpenTimeout   time.Duration
	MaxSnapshots  int
	FreeSpaceFunc func(dir string) (uint64, error)
	ReadOnly      bool
}

// Store wraps an open bbolt database with versioned migrations, JSON helpers,
// and crash-consistent snapshot/restore operations.
type Store struct {
	db           *bolt.DB
	path         string
	clk          clock.Clock
	maxSnapshots int
	freeSpaceFn  func(dir string) (uint64, error)
}

// Open opens (or creates) the bbolt database at path and applies pending migrations.
func Open(ctx context.Context, path string, opts Options) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("open store cancelled: %w", err)
	}
	if path == "" {
		return nil, ErrEmptyPath
	}

	cleanPath := filepath.Clean(path)
	if !opts.ReadOnly {
		if err := os.MkdirAll(filepath.Dir(cleanPath), defaults.StateDirMode); err != nil {
			return nil, fmt.Errorf("create store directory: %w", err)
		}
	}

	cfg := resolveOptions(opts)
	db, err := bolt.Open(cleanPath, defaults.StoreFileMode, &bolt.Options{
		Timeout:  cfg.OpenTimeout,
		ReadOnly: cfg.ReadOnly,
	})
	if err != nil {
		if errors.Is(err, bolterrors.ErrTimeout) {
			return nil, fmt.Errorf("%w (%q after %v): %w", ErrDatabaseLocked, cleanPath, cfg.OpenTimeout, err)
		}
		return nil, fmt.Errorf("open bbolt %q: %w", cleanPath, err)
	}

	s := &Store{
		db:           db,
		path:         cleanPath,
		clk:          cfg.Clock,
		maxSnapshots: cfg.MaxSnapshots,
		freeSpaceFn:  cfg.FreeSpaceFunc,
	}

	if !cfg.ReadOnly {
		if err := s.runMigrations(ctx, cfg.Migrations); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	return s, nil
}

func resolveOptions(opts Options) Options {
	if opts.OpenTimeout <= 0 {
		opts.OpenTimeout = defaults.StoreOpenTimeout
	}
	if opts.Clock == nil {
		opts.Clock = clock.NewReal()
	}
	if opts.MaxSnapshots <= 0 {
		opts.MaxSnapshots = defaults.StoreMaxSnapshots
	}
	if opts.FreeSpaceFunc == nil {
		opts.FreeSpaceFunc = availableDiskBytes
	}
	if opts.Migrations == nil {
		opts.Migrations = DefaultMigrations()
	}

	return opts
}

// Close flushes and closes the underlying bbolt database.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close store: %w", err)
	}

	return nil
}

// Path returns the cleaned filesystem path of the opened database.
func (s *Store) Path() string {
	return s.path
}

// Version returns the current persisted schema version.
func (s *Store) Version() (uint32, error) {
	return s.readSchemaVersion()
}

// LatestSnapshot returns metadata about the most recent pre-migration backup, if any.
func (s *Store) LatestSnapshot() (SnapshotInfo, bool, error) {
	var (
		info  SnapshotInfo
		found bool
	)

	err := s.db.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte(BucketMeta))
		if meta == nil {
			return nil
		}
		raw := meta.Get([]byte(metaKeyLatestSnapshot))
		if len(raw) == 0 {
			return nil
		}
		if err := json.Unmarshal(raw, &info); err != nil {
			return fmt.Errorf("unmarshal snapshot info: %w", err)
		}
		found = true
		return nil
	})
	if err != nil {
		return SnapshotInfo{}, false, err
	}

	return info, found, nil
}

// View executes a read-only transaction if ctx is still active.
func (s *Store) View(ctx context.Context, fn func(tx *bolt.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("store view cancelled: %w", err)
	}

	return s.db.View(fn)
}

// Update executes a read-write transaction if ctx is still active.
func (s *Store) Update(ctx context.Context, fn func(tx *bolt.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("store update cancelled: %w", err)
	}

	return s.db.Update(fn)
}

// PutJSON marshals val as JSON and writes it under key in bucket.
func (s *Store) PutJSON(ctx context.Context, bucket, key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return fmt.Errorf("marshal json for %s/%s: %w", bucket, key, err)
	}

	return s.Update(ctx, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return fmt.Errorf("%w: bucket %q", ErrNotFound, bucket)
		}
		if err := b.Put([]byte(key), raw); err != nil {
			return fmt.Errorf("put %s/%s: %w", bucket, key, err)
		}
		return nil
	})
}

// GetJSON reads key from bucket and unmarshals its JSON payload into dst.
func (s *Store) GetJSON(ctx context.Context, bucket, key string, dst any) error {
	return s.View(ctx, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return fmt.Errorf("%w: bucket %q", ErrNotFound, bucket)
		}
		raw := b.Get([]byte(key))
		if raw == nil {
			return fmt.Errorf("%w: %s/%s", ErrNotFound, bucket, key)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("unmarshal %s/%s: %w", bucket, key, err)
		}
		return nil
	})
}

// Delete removes key from bucket.
func (s *Store) Delete(ctx context.Context, bucket, key string) error {
	return s.Update(ctx, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return fmt.Errorf("%w: bucket %q", ErrNotFound, bucket)
		}
		if err := b.Delete([]byte(key)); err != nil {
			return fmt.Errorf("delete %s/%s: %w", bucket, key, err)
		}
		return nil
	})
}
