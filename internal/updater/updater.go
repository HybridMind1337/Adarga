package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/store"
)

const (
	maxManifestBytes = 256 * 1024
	maxBinaryBytes   = 128 << 20 // 128 MiB cap
	binaryFileMode   = 0o755
	prevBinarySuffix = ".prev"
)

// SignedManifest is verified in full by minisign; Version enforces anti-downgrade.
type SignedManifest struct {
	Version     string            `json:"version"`
	PublishedAt time.Time         `json:"published_at"`
	BinaryURLs  map[string]string `json:"binary_urls"` // "<os>-<arch>" -> download URL
	Checksums   map[string]string `json:"checksums"`   // "<os>-<arch>" -> hex SHA-256
}

// Release describes a verified release ready for atomic application.
type Release struct {
	Manifest    SignedManifest
	RawManifest []byte
	Signature   []byte
	BinaryURL   string
	ExpectedSHA string
}

// Options configures the self-updater's trust anchors, target binary path, and store.
type Options struct {
	CurrentVersion   string
	ManifestURL      string
	SignatureURL     string
	BinaryPath       string
	PlatformKey      string // defaults to runtime.GOOS + "-" + runtime.GOARCH
	PrimaryPublicKey string
	NextPublicKey    string
	Store            *store.Store
	HTTPClient       *http.Client
}

// Client checks, verifies, applies, and rolls back signed Adarga releases.
type Client struct {
	opts   Options
	client *http.Client
}

// New constructs a signed self-update Client.
func New(opts Options) *Client {
	if opts.PrimaryPublicKey == "" {
		opts.PrimaryPublicKey = ReleasePublicKey
	}
	if opts.NextPublicKey == "" {
		opts.NextPublicKey = NextPublicKey
	}
	if opts.PlatformKey == "" {
		opts.PlatformKey = runtime.GOOS + "-" + runtime.GOARCH
	}
	if opts.SignatureURL == "" && opts.ManifestURL != "" {
		opts.SignatureURL = opts.ManifestURL + ".minisig"
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaults.HTTPClientTimeout}
	}
	return &Client{opts: opts, client: client}
}

// Check downloads and cryptographically verifies the remote manifest and reports
// whether a strictly newer release is available.
func (c *Client) Check(ctx context.Context) (rel Release, available bool, err error) {
	if c.opts.ManifestURL == "" {
		return Release{}, false, fmt.Errorf("updater: manifest URL not configured")
	}
	rawManifest, err := c.fetchBytes(ctx, c.opts.ManifestURL, maxManifestBytes)
	if err != nil {
		return Release{}, false, fmt.Errorf("fetch manifest: %w", err)
	}
	sigDoc, err := c.fetchBytes(ctx, c.opts.SignatureURL, maxManifestBytes)
	if err != nil {
		return Release{}, false, fmt.Errorf("fetch signature: %w", err)
	}
	if verifyErr := VerifyMinisign(rawManifest, sigDoc, c.opts.PrimaryPublicKey, c.opts.NextPublicKey); verifyErr != nil {
		return Release{}, false, verifyErr
	}

	var manifest SignedManifest
	if unmarshalErr := json.Unmarshal(rawManifest, &manifest); unmarshalErr != nil {
		return Release{}, false, fmt.Errorf("parse signed manifest: %w", unmarshalErr)
	}

	cmpRes, cmpErr := CompareSemver(manifest.Version, c.opts.CurrentVersion)
	if cmpErr != nil {
		return Release{}, false, cmpErr
	}

	rel = Release{
		Manifest:    manifest,
		RawManifest: rawManifest,
		Signature:   sigDoc,
		BinaryURL:   manifest.BinaryURLs[c.opts.PlatformKey],
		ExpectedSHA: strings.ToLower(strings.TrimSpace(manifest.Checksums[c.opts.PlatformKey])),
	}
	return rel, cmpRes > 0, nil
}

// Apply re-verifies the minisign signature, enforces strict anti-downgrade,
// downloads and SHA-256 verifies the binary, backs up the current binary, and
// atomically swaps the replacement binary into place.
func (c *Client) Apply(ctx context.Context, rel Release) error {
	if err := VerifyMinisign(rel.RawManifest, rel.Signature, c.opts.PrimaryPublicKey, c.opts.NextPublicKey); err != nil {
		return err
	}
	cmpRes, err := CompareSemver(rel.Manifest.Version, c.opts.CurrentVersion)
	if err != nil {
		return err
	}
	if cmpRes <= 0 {
		return fmt.Errorf("%w: target=%s current=%s", ErrDowngradeRejected, rel.Manifest.Version, c.opts.CurrentVersion)
	}
	if rel.BinaryURL == "" || rel.ExpectedSHA == "" {
		return fmt.Errorf("updater: release %s missing artifact for %s", rel.Manifest.Version, c.opts.PlatformKey)
	}
	if c.opts.BinaryPath == "" {
		return fmt.Errorf("updater: binary path must be configured")
	}

	binBytes, err := c.fetchBytes(ctx, rel.BinaryURL, maxBinaryBytes)
	if err != nil {
		return fmt.Errorf("download release binary: %w", err)
	}
	sum := sha256.Sum256(binBytes)
	gotSHA := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotSHA, rel.ExpectedSHA) {
		return fmt.Errorf("%w: got %s want %s", ErrChecksumMismatch, gotSHA, rel.ExpectedSHA)
	}

	return atomicSwapBinary(c.opts.BinaryPath, binBytes)
}

// Rollback restores BOTH the previous binary (.prev backup) AND the latest
// pre-migration bbolt database snapshot (if present in the store).
func (c *Client) Rollback(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("rollback cancelled: %w", err)
	}
	var errs []error

	if c.opts.BinaryPath != "" {
		prevPath := filepath.Clean(c.opts.BinaryPath) + prevBinarySuffix
		if _, statErr := os.Stat(prevPath); statErr != nil {
			errs = append(errs, fmt.Errorf("previous binary backup %q missing: %w", prevPath, statErr))
		} else if renErr := os.Rename(prevPath, filepath.Clean(c.opts.BinaryPath)); renErr != nil {
			errs = append(errs, fmt.Errorf("restore previous binary: %w", renErr))
		}
	}

	if c.opts.Store != nil {
		snap, ok, snapErr := c.opts.Store.LatestSnapshot()
		if snapErr != nil {
			errs = append(errs, fmt.Errorf("inspect pre-migration snapshot: %w", snapErr))
		} else if ok && snap.Path != "" {
			dbPath := c.opts.Store.Path()
			if closeErr := c.opts.Store.Close(); closeErr != nil {
				errs = append(errs, fmt.Errorf("close store for rollback: %w", closeErr))
			} else if restoreErr := store.RestoreSnapshot(snap.Path, dbPath); restoreErr != nil {
				errs = append(errs, fmt.Errorf("restore pre-migration db snapshot: %w", restoreErr))
			}
		}
	}

	return errors.Join(errs...)
}

func (c *Client) fetchBytes(ctx context.Context, targetURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return nil, err
	}
	return data, nil
}

func atomicSwapBinary(targetPath string, newBytes []byte) error {
	clean := filepath.Clean(targetPath)
	dir := filepath.Dir(clean)
	tmp, err := os.CreateTemp(dir, ".adarga-update-*.tmp")
	if err != nil {
		return fmt.Errorf("create update temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, writeErr := tmp.Write(newBytes); writeErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("write update temp binary: %w", writeErr)
	}
	if chmodErr := tmp.Chmod(binaryFileMode); chmodErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod update temp binary: %w", chmodErr)
	}
	if syncErr := tmp.Sync(); syncErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync update temp binary: %w", syncErr)
	}
	if closeErr := tmp.Close(); closeErr != nil {
		return fmt.Errorf("close update temp binary: %w", closeErr)
	}

	// Copy current binary to .prev backup before atomic rename.
	if oldBytes, readErr := os.ReadFile(clean); readErr == nil {
		prevPath := clean + prevBinarySuffix
		if bakErr := os.WriteFile(prevPath, oldBytes, binaryFileMode); bakErr != nil { //nolint:gosec // Executable rollback backup intentionally retains 0755 mode.
			return fmt.Errorf("backup previous binary: %w", bakErr)
		}
	}

	if renErr := os.Rename(tmpPath, clean); renErr != nil {
		return fmt.Errorf("replace binary %q: %w", clean, renErr)
	}
	cleanup = false
	return nil
}
