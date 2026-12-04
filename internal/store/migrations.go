package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"

	bolt "go.etcd.io/bbolt"
)

const versionByteLen = 4

func validateMigrations(migrations []Migration) error {
	var prev uint32
	for _, m := range migrations {
		if m.Version == 0 || m.Version <= prev || m.Up == nil {
			return fmt.Errorf("%w: version %d after %d", ErrInvalidMigrations, m.Version, prev)
		}
		prev = m.Version
	}

	return nil
}

func (s *Store) runMigrations(ctx context.Context, migrations []Migration) error {
	if err := validateMigrations(migrations); err != nil {
		return err
	}

	current, err := s.readSchemaVersion()
	if err != nil {
		return err
	}

	var target uint32
	if len(migrations) > 0 {
		target = migrations[len(migrations)-1].Version
	}

	if current > target {
		return fmt.Errorf("%w: disk=%d binary=%d", ErrSchemaTooNew, current, target)
	}
	if current == target {
		return nil
	}

	// Create a crash-consistent backup copy before migrating any existing database.
	var snap *SnapshotInfo
	if current > 0 {
		info, snapErr := s.createPreMigrationSnapshot(ctx, current, target)
		if snapErr != nil {
			return fmt.Errorf("create pre-migration snapshot: %w", snapErr)
		}
		snap = &info
	}

	for _, m := range migrations {
		if m.Version <= current {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("migration v%d cancelled: %w", m.Version, err)
		}
		if err := s.applyMigration(m, snap); err != nil {
			return fmt.Errorf("apply migration v%d (%s): %w", m.Version, m.Description, err)
		}
	}

	return nil
}

func (s *Store) applyMigration(m Migration, snap *SnapshotInfo) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := m.Up(tx); err != nil {
			return err
		}

		meta, err := tx.CreateBucketIfNotExists([]byte(BucketMeta))
		if err != nil {
			return fmt.Errorf("ensure meta bucket: %w", err)
		}

		var buf [versionByteLen]byte
		binary.BigEndian.PutUint32(buf[:], m.Version)
		if err := meta.Put([]byte(metaKeySchemaVersion), buf[:]); err != nil {
			return fmt.Errorf("persist schema version %d: %w", m.Version, err)
		}

		if snap != nil {
			raw, marshalErr := json.Marshal(snap)
			if marshalErr != nil {
				return fmt.Errorf("marshal snapshot info: %w", marshalErr)
			}
			if err := meta.Put([]byte(metaKeyLatestSnapshot), raw); err != nil {
				return fmt.Errorf("persist snapshot metadata: %w", err)
			}
		}

		return nil
	})
}

func (s *Store) createPreMigrationSnapshot(ctx context.Context, fromVersion, toVersion uint32) (SnapshotInfo, error) {
	now := s.clk.Now().UTC()
	name := fmt.Sprintf("%s.pre-v%d.%d.bak", filepath.Base(s.path), fromVersion, now.UnixNano())
	dest := filepath.Join(filepath.Dir(s.path), name)

	if err := s.Snapshot(ctx, dest); err != nil {
		return SnapshotInfo{}, err
	}
	if err := s.pruneSnapshots(); err != nil {
		return SnapshotInfo{}, err
	}

	return SnapshotInfo{
		Path:        dest,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		CreatedAt:   now,
	}, nil
}

func (s *Store) readSchemaVersion() (uint32, error) {
	var ver uint32
	err := s.db.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte(BucketMeta))
		if meta == nil {
			return nil
		}
		raw := meta.Get([]byte(metaKeySchemaVersion))
		if len(raw) == 0 {
			return nil
		}
		if len(raw) != versionByteLen {
			return fmt.Errorf("corrupt schema version length: %d", len(raw))
		}
		ver = binary.BigEndian.Uint32(raw)
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}

	return ver, nil
}
