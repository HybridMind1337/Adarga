package store_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/store"
)

type sampleRecord struct {
	Label string `json:"label"`
	Value int    `json:"value"`
}

func TestOpenCRUDAndIdempotentReopen(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "adarga.db")

	st, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	ver, err := st.Version()
	if err != nil || ver != store.CurrentSchemaVersion {
		t.Fatalf("Version = (%d, %v), want (%d, nil)", ver, err, store.CurrentSchemaVersion)
	}

	// Brand-new DB does not need a pre-migration snapshot.
	if _, ok, snapErr := st.LatestSnapshot(); snapErr != nil || ok {
		t.Fatalf("expected no snapshot on fresh DB, got ok=%v err=%v", ok, snapErr)
	}

	want := sampleRecord{Label: "ssh", Value: 22}
	if putErr := st.PutJSON(ctx, store.BucketBaselines, "svc:ssh", want); putErr != nil {
		t.Fatalf("PutJSON failed: %v", putErr)
	}

	var got sampleRecord
	if getErr := st.GetJSON(ctx, store.BucketBaselines, "svc:ssh", &got); getErr != nil {
		t.Fatalf("GetJSON failed: %v", getErr)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	if delErr := st.Delete(ctx, store.BucketBaselines, "svc:ssh"); delErr != nil {
		t.Fatalf("Delete failed: %v", delErr)
	}
	if missErr := st.GetJSON(ctx, store.BucketBaselines, "svc:ssh", &got); !errors.Is(missErr, store.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", missErr)
	}

	if closeErr := st.Close(); closeErr != nil {
		t.Fatalf("Close failed: %v", closeErr)
	}

	// Reopening is idempotent and preserves schema version.
	st2, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = st2.Close() }()

	ver2, err := st2.Version()
	if err != nil || ver2 != store.CurrentSchemaVersion {
		t.Fatalf("reopen Version = (%d, %v), want %d", ver2, err, store.CurrentSchemaVersion)
	}
}

func TestMigrationCreatesPreMigrationBackupAndRollbackRestores(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state", "adarga.db")
	clk := clock.NewManual(time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC), 1000)

	// Step 1: Open v1 database and store baseline data.
	st1, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("Open v1 failed: %v", err)
	}
	v1Data := sampleRecord{Label: "goldsrc", Value: 27015}
	if putErr := st1.PutJSON(ctx, store.BucketBaselines, "svc:cs", v1Data); putErr != nil {
		t.Fatalf("PutJSON v1 failed: %v", putErr)
	}
	if closeErr := st1.Close(); closeErr != nil {
		t.Fatalf("Close v1 failed: %v", closeErr)
	}

	// Step 2: Upgrade to v2; must automatically snapshot v1 before migrating.
	migrationsV2 := append(store.DefaultMigrations(), store.Migration{
		Version:     2,
		Description: "add v2 audit bucket and update baseline record",
		Up: func(tx *bolt.Tx) error {
			if _, bErr := tx.CreateBucketIfNotExists([]byte("v2_audit")); bErr != nil {
				return bErr
			}
			b := tx.Bucket([]byte(store.BucketBaselines))
			return b.Put([]byte("svc:cs"), []byte(`{"label":"goldsrc-v2","value":27016}`))
		},
	})

	st2, err := store.Open(ctx, dbPath, store.Options{
		Clock:      clk,
		Migrations: migrationsV2,
	})
	if err != nil {
		t.Fatalf("Open v2 failed: %v", err)
	}

	ver, err := st2.Version()
	if err != nil || ver != 2 {
		t.Fatalf("Version after v2 migration = (%d, %v), want 2", ver, err)
	}

	snap, ok, err := st2.LatestSnapshot()
	if err != nil || !ok {
		t.Fatalf("LatestSnapshot = (%+v, %v, %v), expected snapshot", snap, ok, err)
	}
	if snap.FromVersion != 1 || snap.ToVersion != 2 {
		t.Fatalf("unexpected snapshot versions: %+v", snap)
	}
	if _, statErr := os.Stat(snap.Path); statErr != nil {
		t.Fatalf("snapshot file missing at %q: %v", snap.Path, statErr)
	}
	if closeErr := st2.Close(); closeErr != nil {
		t.Fatalf("Close v2 failed: %v", closeErr)
	}

	// Step 3: Opening v2 DB with a v1-only binary must fail with ErrSchemaTooNew.
	if _, downErr := store.Open(ctx, dbPath, store.Options{Clock: clk}); !errors.Is(downErr, store.ErrSchemaTooNew) {
		t.Fatalf("downgrade open got %v, want ErrSchemaTooNew", downErr)
	}

	// Step 4: Rollback restores the pre-migration snapshot; v1 binary opens cleanly with v1 data.
	if restoreErr := store.RestoreSnapshot(snap.Path, dbPath); restoreErr != nil {
		t.Fatalf("RestoreSnapshot failed: %v", restoreErr)
	}

	restored, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("reopen after rollback failed: %v", err)
	}
	defer func() { _ = restored.Close() }()

	verAfter, err := restored.Version()
	if err != nil || verAfter != 1 {
		t.Fatalf("Version after rollback = (%d, %v), want 1", verAfter, err)
	}

	var got sampleRecord
	if getErr := restored.GetJSON(ctx, store.BucketBaselines, "svc:cs", &got); getErr != nil {
		t.Fatalf("GetJSON after rollback failed: %v", getErr)
	}
	if got != v1Data {
		t.Fatalf("restored data = %+v, want %+v", got, v1Data)
	}
}

func TestOpenReturnsClearErrorWhenLocked(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "locked.db")

	first, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("initial Open failed: %v", err)
	}
	defer func() { _ = first.Close() }()

	_, lockErr := store.Open(ctx, dbPath, store.Options{
		OpenTimeout: 50 * time.Millisecond,
	})
	if !errors.Is(lockErr, store.ErrDatabaseLocked) {
		t.Fatalf("locked Open got %v, want ErrDatabaseLocked", lockErr)
	}
}

func TestMigrationAbortsOnInsufficientDiskSpaceAndPrunesSnapshots(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "adarga.db")
	clk := clock.NewManual(time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC), 1000)

	st1, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("Open v1 failed: %v", err)
	}
	if closeErr := st1.Close(); closeErr != nil {
		t.Fatalf("Close v1 failed: %v", closeErr)
	}

	// Migration to v2 must abort cleanly if free space is below 2x DB size.
	migrationsV2 := append(store.DefaultMigrations(), store.Migration{
		Version:     2,
		Description: "v2",
		Up:          func(_ *bolt.Tx) error { return nil },
	})

	_, lowSpaceErr := store.Open(ctx, dbPath, store.Options{
		Clock:      clk,
		Migrations: migrationsV2,
		FreeSpaceFunc: func(_ string) (uint64, error) {
			return 1, nil
		},
	})
	if !errors.Is(lowSpaceErr, store.ErrInsufficientDiskSpace) {
		t.Fatalf("low-space migration got %v, want ErrInsufficientDiskSpace", lowSpaceErr)
	}

	// Confirm database stayed cleanly at v1 without running v2.
	checkV1, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("reopen v1 failed: %v", err)
	}
	ver, err := checkV1.Version()
	if err != nil || ver != 1 {
		t.Fatalf("schema mutated despite insufficient disk space: ver=%d err=%v", ver, err)
	}
	if closeErr := checkV1.Close(); closeErr != nil {
		t.Fatalf("close checkV1 failed: %v", closeErr)
	}

	// Run 3 sequential upgrades (v1->v2->v3->v4) with MaxSnapshots=2 and verify pruning.
	migs := store.DefaultMigrations()
	for targetVer := uint32(2); targetVer <= 4; targetVer++ {
		clk.Advance(time.Second)
		migs = append(migs, store.Migration{
			Version:     targetVer,
			Description: "step",
			Up:          func(_ *bolt.Tx) error { return nil },
		})
		st, upErr := store.Open(ctx, dbPath, store.Options{
			Clock:        clk,
			Migrations:   migs,
			MaxSnapshots: 2,
		})
		if upErr != nil {
			t.Fatalf("upgrade to v%d failed: %v", targetVer, upErr)
		}
		if closeErr := st.Close(); closeErr != nil {
			t.Fatalf("close v%d failed: %v", targetVer, closeErr)
		}
	}

	matches, err := filepath.Glob(filepath.Join(dir, "adarga.db.pre-v*.bak"))
	if err != nil {
		t.Fatalf("glob snapshots failed: %v", err)
	}
	if len(matches) != 2 {
		t.Fatalf("retained snapshots = %d (%v), want capped at 2", len(matches), matches)
	}
}
