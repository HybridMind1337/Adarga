package updater_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/updater"
)

func TestSignedUpdateAntiDowngradeKeyRotationAndRollback(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key 1: %v", err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key 2: %v", err)
	}
	keyID1 := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	keyID2 := [8]byte{9, 10, 11, 12, 13, 14, 15, 16}
	pubStr1 := updater.EncodeMinisignPublicKey(keyID1, pub1)
	pubStr2 := updater.EncodeMinisignPublicKey(keyID2, pub2)

	newBinary := []byte("#!/bin/sh\necho adarga-v1.2.0\n")
	binSum := sha256.Sum256(newBinary)
	binSHA := hex.EncodeToString(binSum[:])

	manifestRaw := make([]byte, 0, 256)
	var sigRaw []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload []byte
		switch r.URL.Path {
		case "/manifest.json":
			payload = manifestRaw
		case "/manifest.json.minisig":
			payload = sigRaw
		case "/adarga-linux-amd64":
			payload = newBinary
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if _, wErr := w.Write(payload); wErr != nil {
			t.Errorf("write %s: %v", r.URL.Path, wErr)
		}
	}))
	defer srv.Close()

	signManifest := func(ver, sha string, id [8]byte, priv ed25519.PrivateKey) {
		m := updater.SignedManifest{
			Version:     ver,
			PublishedAt: time.Now().UTC(),
			BinaryURLs:  map[string]string{"linux-amd64": srv.URL + "/adarga-linux-amd64"},
			Checksums:   map[string]string{"linux-amd64": sha},
		}
		var mErr error
		manifestRaw, mErr = json.Marshal(m)
		if mErr != nil {
			t.Fatalf("marshal manifest: %v", mErr)
		}
		sigRaw = []byte(updater.SignMinisign(id, priv, manifestRaw, "adarga test"))
	}

	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "adarga")
	if writeErr := os.WriteFile(binPath, []byte("old-binary-v1.0.0"), 0o600); writeErr != nil {
		t.Fatalf("write old binary: %v", writeErr)
	}

	// Open a v1 DB and migrate to v2 so LatestSnapshot exists for paired Binary+DB Rollback test!
	dbPath := filepath.Join(tmpDir, "adarga.db")
	stV1, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("open v1 store: %v", err)
	}
	if putErr := stV1.PutJSON(ctx, store.BucketMeta, "marker", "v1-state"); putErr != nil {
		t.Fatalf("put v1 marker: %v", putErr)
	}
	if closeErr := stV1.Close(); closeErr != nil {
		t.Fatalf("close v1 store: %v", closeErr)
	}

	migs := append(store.DefaultMigrations(), store.Migration{
		Version:     2,
		Description: "test v2 schema",
		Up:          func(_ *bolt.Tx) error { return nil },
	})
	stV2, err := store.Open(ctx, dbPath, store.Options{Migrations: migs})
	if err != nil {
		t.Fatalf("migrate to v2 store: %v", err)
	}
	if putErr := stV2.PutJSON(ctx, store.BucketMeta, "marker", "v2-state"); putErr != nil {
		t.Fatalf("put v2 marker: %v", putErr)
	}

	client := updater.New(updater.Options{
		CurrentVersion:   "v1.0.0",
		ManifestURL:      srv.URL + "/manifest.json",
		BinaryPath:       binPath,
		PlatformKey:      "linux-amd64",
		PrimaryPublicKey: pubStr1,
		NextPublicKey:    pubStr2,
		Store:            stV2,
		HTTPClient:       srv.Client(),
	})

	// 1. Downgrade attempt (v0.9.0 <= v1.0.0) MUST be rejected.
	signManifest("v0.9.0", binSHA, keyID1, priv1)
	relOld, avail, err := client.Check(ctx)
	if err != nil || avail {
		t.Fatalf("downgrade Check = (avail=%v, err=%v), want (false, nil)", avail, err)
	}
	if applyErr := client.Apply(ctx, relOld); !errors.Is(applyErr, updater.ErrDowngradeRejected) {
		t.Fatalf("Apply downgrade err = %v, want ErrDowngradeRejected", applyErr)
	}

	// 2. Tampered manifest signature MUST be rejected.
	signManifest("v1.2.0", binSHA, keyID1, priv1)
	manifestRaw = append(manifestRaw, ' ')
	if _, _, checkErr := client.Check(ctx); !errors.Is(checkErr, updater.ErrInvalidSignature) {
		t.Fatalf("tampered manifest Check err = %v, want ErrInvalidSignature", checkErr)
	}

	// 3. Valid upgrade signed by rotation-bridge NextPublicKey succeeds!
	signManifest("v1.2.0", binSHA, keyID2, priv2)
	relNew, avail, err := client.Check(ctx)
	if err != nil || !avail {
		t.Fatalf("valid Check = (avail=%v, err=%v), want (true, nil)", avail, err)
	}
	if applyErr := client.Apply(ctx, relNew); applyErr != nil {
		t.Fatalf("Apply valid upgrade failed: %v", applyErr)
	}
	gotBin, err := os.ReadFile(binPath)
	if err != nil || !bytes.Equal(gotBin, newBinary) {
		t.Fatalf("upgraded binary content mismatch: %q (%v)", string(gotBin), err)
	}

	// 4. Rollback restores BOTH the previous binary AND the pre-migration v1 DB snapshot!
	if rbErr := client.Rollback(ctx); rbErr != nil {
		t.Fatalf("Rollback failed: %v", rbErr)
	}
	restoredBin, err := os.ReadFile(binPath)
	if err != nil || string(restoredBin) != "old-binary-v1.0.0" {
		t.Fatalf("rolled-back binary = %q, want old-binary-v1.0.0", string(restoredBin))
	}
	stCheck, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatalf("reopen rolled-back v1 store: %v", err)
	}
	defer func() {
		if closeErr := stCheck.Close(); closeErr != nil {
			t.Errorf("close restored store: %v", closeErr)
		}
	}()
	var marker string
	if getErr := stCheck.GetJSON(ctx, store.BucketMeta, "marker", &marker); getErr != nil || marker != "v1-state" {
		t.Fatalf("rolled-back DB marker = (%q, %v), want v1-state", marker, getErr)
	}
}
