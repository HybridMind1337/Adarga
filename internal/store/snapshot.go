package store

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	bolt "go.etcd.io/bbolt"

	"github.com/hybridmind1337/adarga/internal/defaults"
)

// Snapshot writes a crash-consistent, atomic copy of the database to destPath
// while the store remains open and serving readers. It verifies free filesystem
// space before copying so low-disk hosts fail cleanly without partial backups.
func (s *Store) Snapshot(ctx context.Context, destPath string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("snapshot cancelled: %w", err)
	}
	if destPath == "" {
		return ErrEmptyPath
	}

	cleanDest := filepath.Clean(destPath)
	dir := filepath.Dir(cleanDest)
	if err := os.MkdirAll(dir, defaults.StateDirMode); err != nil {
		return fmt.Errorf("create snapshot dir: %w", err)
	}

	if err := s.ensureFreeSpaceForSnapshot(dir); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".adarga-snap-*.tmp")
	if err != nil {
		return fmt.Errorf("create snapshot temp file: %w", err)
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
		return fmt.Errorf("chmod snapshot temp file: %w", chmodErr)
	}

	err = s.db.View(func(tx *bolt.Tx) error {
		_, writeErr := tx.WriteTo(tmp)
		return writeErr
	})
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write snapshot payload: %w", err)
	}
	if syncErr := tmp.Sync(); syncErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync snapshot temp file: %w", syncErr)
	}
	if closeErr := tmp.Close(); closeErr != nil {
		return fmt.Errorf("close snapshot temp file: %w", closeErr)
	}

	if renameErr := os.Rename(tmpPath, cleanDest); renameErr != nil {
		return fmt.Errorf("rename snapshot to %q: %w", cleanDest, renameErr)
	}
	cleanup = false
	return nil
}

// RestoreSnapshot atomically replaces dbPath with a previously captured snapshot file.
// The caller must close any open Store pointing to dbPath before invoking RestoreSnapshot.
func RestoreSnapshot(snapshotPath, dbPath string) error {
	if snapshotPath == "" || dbPath == "" {
		return ErrEmptyPath
	}

	cleanSrc := filepath.Clean(snapshotPath)
	cleanDst := filepath.Clean(dbPath)

	src, err := os.Open(cleanSrc)
	if err != nil {
		return fmt.Errorf("open snapshot %q: %w", cleanSrc, err)
	}
	defer func() { _ = src.Close() }()

	dir := filepath.Dir(cleanDst)
	if mkdirErr := os.MkdirAll(dir, defaults.StateDirMode); mkdirErr != nil {
		return fmt.Errorf("create restore dir: %w", mkdirErr)
	}

	tmp, err := os.CreateTemp(dir, ".adarga-restore-*.tmp")
	if err != nil {
		return fmt.Errorf("create restore temp file: %w", err)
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
		return fmt.Errorf("chmod restore temp file: %w", chmodErr)
	}
	if _, copyErr := io.Copy(tmp, src); copyErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy snapshot to temp: %w", copyErr)
	}
	if syncErr := tmp.Sync(); syncErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync restore temp: %w", syncErr)
	}
	if closeErr := tmp.Close(); closeErr != nil {
		return fmt.Errorf("close restore temp: %w", closeErr)
	}

	if renameErr := os.Rename(tmpPath, cleanDst); renameErr != nil {
		return fmt.Errorf("replace database %q: %w", cleanDst, renameErr)
	}
	cleanup = false
	return nil
}

func (s *Store) ensureFreeSpaceForSnapshot(destDir string) error {
	info, err := os.Stat(s.path)
	if err != nil {
		return fmt.Errorf("stat database %q: %w", s.path, err)
	}

	var dbSize uint64
	if info.Size() > 0 {
		dbSize = uint64(info.Size()) //nolint:gosec // Guarded by info.Size() > 0 check above.
	}
	required := dbSize * defaults.StoreSnapshotFreeSpaceMultiplier

	freeBytes, err := s.freeSpaceFn(destDir)
	if err != nil {
		return fmt.Errorf("check free disk space in %q: %w", destDir, err)
	}
	if freeBytes < required {
		return fmt.Errorf("%w: need %d bytes, available %d bytes", ErrInsufficientDiskSpace, required, freeBytes)
	}

	return nil
}

func (s *Store) pruneSnapshots() error {
	dir := filepath.Dir(s.path)
	prefix := filepath.Base(s.path) + ".pre-v"

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list snapshot dir %q: %w", dir, err)
	}

	type snapFile struct {
		path    string
		modTime int64
	}

	var matches []snapFile
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".bak") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		matches = append(matches, snapFile{
			path:    filepath.Join(dir, name),
			modTime: info.ModTime().UnixNano(),
		})
	}

	if len(matches) <= s.maxSnapshots {
		return nil
	}

	slices.SortFunc(matches, func(a, b snapFile) int {
		if a.modTime != b.modTime {
			if a.modTime < b.modTime {
				return -1
			}
			return 1
		}
		return strings.Compare(a.path, b.path)
	})

	toRemove := len(matches) - s.maxSnapshots
	for i := range toRemove {
		if rmErr := os.Remove(matches[i].path); rmErr != nil && !os.IsNotExist(rmErr) {
			return fmt.Errorf("prune old snapshot %q: %w", matches[i].path, rmErr)
		}
	}

	return nil
}
