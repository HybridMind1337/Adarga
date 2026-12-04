// Package updater implements cryptographically verified (minisign Ed25519 +
// SHA-256), downgrade-protected self-updates with atomic binary replacement and
// paired binary + pre-migration bbolt database rollback.
package updater

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	minisignKeyIDLen     = 8
	minisignAlgLen       = 2
	minisignPubKeyBinLen = minisignAlgLen + minisignKeyIDLen + ed25519.PublicKeySize
	minisignSigBinLen    = minisignAlgLen + minisignKeyIDLen + ed25519.SignatureSize
	minisignAlgEd25519   = "Ed"
	semverParts          = 3
	minisignMinSigLines  = 2
)

var (
	// ErrInvalidSignature is returned when minisign verification fails.
	ErrInvalidSignature = errors.New("updater: invalid minisign signature")
	// ErrDowngradeRejected is returned when a release version is <= current version.
	ErrDowngradeRejected = errors.New("updater: release version is not newer than current version")
	// ErrChecksumMismatch is returned when the downloaded binary SHA-256 does not match the signed manifest.
	ErrChecksumMismatch = errors.New("updater: downloaded binary SHA-256 checksum mismatch")
	// ErrNoPublicKey is returned when no embedded release public key is configured.
	ErrNoPublicKey = errors.New("updater: no minisign release public key configured")
)

// ReleasePublicKey and NextPublicKey are compile-time trust anchors injected via
// -ldflags. NextPublicKey enables the documented two-release key rotation bridge.
var (
	ReleasePublicKey = ""
	NextPublicKey    = ""
)

type parsedPubKey struct {
	keyID [minisignKeyIDLen]byte
	pub   ed25519.PublicKey
}

type parsedSig struct {
	keyID [minisignKeyIDLen]byte
	sig   []byte
}

// EncodeMinisignPublicKey encodes an Ed25519 public key and 8-byte key ID into
// standard minisign base64 public key format ("RW...").
func EncodeMinisignPublicKey(keyID [minisignKeyIDLen]byte, pub ed25519.PublicKey) string {
	buf := make([]byte, 0, minisignPubKeyBinLen)
	buf = append(buf, minisignAlgEd25519...)
	buf = append(buf, keyID[:]...)
	buf = append(buf, pub...)
	return base64.StdEncoding.EncodeToString(buf)
}

// SignMinisign creates a standard two-line minisign signature ("Ed" Ed25519) over payload.
func SignMinisign(keyID [minisignKeyIDLen]byte, priv ed25519.PrivateKey, payload []byte, untrustedComment string) string {
	sigBytes := ed25519.Sign(priv, payload)
	buf := make([]byte, 0, minisignSigBinLen)
	buf = append(buf, minisignAlgEd25519...)
	buf = append(buf, keyID[:]...)
	buf = append(buf, sigBytes...)
	if untrustedComment == "" {
		untrustedComment = "untrusted comment: adarga release signature"
	}
	return untrustedComment + "\n" + base64.StdEncoding.EncodeToString(buf) + "\n"
}

// VerifyMinisign verifies a standard minisign signature against one or more
// trusted base64 public keys (supporting primary + rotation-bridge next key).
func VerifyMinisign(payload, sigDoc []byte, pubKeys ...string) error {
	keys := make([]parsedPubKey, 0, len(pubKeys))
	for _, raw := range pubKeys {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		pk, err := parseMinisignPubKey(raw)
		if err != nil {
			return err
		}
		keys = append(keys, pk)
	}
	if len(keys) == 0 {
		return ErrNoPublicKey
	}

	ps, err := parseMinisignSig(sigDoc)
	if err != nil {
		return err
	}

	for _, pk := range keys {
		if bytes.Equal(pk.keyID[:], ps.keyID[:]) && ed25519.Verify(pk.pub, payload, ps.sig) {
			return nil
		}
	}
	return ErrInvalidSignature
}

func parseMinisignPubKey(raw string) (parsedPubKey, error) {
	// Support either single-line base64 key or two-line .pub file with comment line.
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	b64 := strings.TrimSpace(lines[len(lines)-1])
	bin, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(bin) != minisignPubKeyBinLen || string(bin[:minisignAlgLen]) != minisignAlgEd25519 {
		return parsedPubKey{}, fmt.Errorf("%w: malformed public key", ErrInvalidSignature)
	}
	var pk parsedPubKey
	copy(pk.keyID[:], bin[minisignAlgLen:minisignAlgLen+minisignKeyIDLen])
	pk.pub = ed25519.PublicKey(bin[minisignAlgLen+minisignKeyIDLen:])
	return pk, nil
}

func parseMinisignSig(doc []byte) (parsedSig, error) {
	lines := strings.Split(strings.TrimSpace(string(doc)), "\n")
	if len(lines) < minisignMinSigLines {
		return parsedSig{}, fmt.Errorf("%w: truncated signature document", ErrInvalidSignature)
	}
	bin, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(bin) != minisignSigBinLen {
		return parsedSig{}, fmt.Errorf("%w: malformed signature encoding", ErrInvalidSignature)
	}
	if string(bin[:minisignAlgLen]) != minisignAlgEd25519 {
		return parsedSig{}, fmt.Errorf("%w: unsupported minisign algorithm %q", ErrInvalidSignature, string(bin[:minisignAlgLen]))
	}
	var ps parsedSig
	copy(ps.keyID[:], bin[minisignAlgLen:minisignAlgLen+minisignKeyIDLen])
	ps.sig = bin[minisignAlgLen+minisignKeyIDLen:]
	return ps, nil
}

type semver struct {
	major int
	minor int
	patch int
	pre   string
}

// CompareSemver compares two semantic versions (with optional leading "v").
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareSemver(a, b string) (int, error) {
	va, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	if c := cmp.Compare(va.major, vb.major); c != 0 {
		return c, nil
	}
	if c := cmp.Compare(va.minor, vb.minor); c != 0 {
		return c, nil
	}
	if c := cmp.Compare(va.patch, vb.patch); c != 0 {
		return c, nil
	}
	// Release without prerelease suffix sorts higher than prerelease (e.g. 1.0.0 > 1.0.0-rc1).
	switch {
	case va.pre == vb.pre:
		return 0, nil
	case va.pre == "":
		return 1, nil
	case vb.pre == "":
		return -1, nil
	default:
		return cmp.Compare(va.pre, vb.pre), nil
	}
}

func parseSemver(raw string) (semver, error) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	s, _, _ = strings.Cut(s, "+")
	core, pre, _ := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != semverParts {
		return semver{}, fmt.Errorf("invalid semver %q", raw)
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return semver{}, fmt.Errorf("invalid semver major %q", raw)
	}
	minVer, err := strconv.Atoi(parts[1])
	if err != nil || minVer < 0 {
		return semver{}, fmt.Errorf("invalid semver minor %q", raw)
	}
	pat, err := strconv.Atoi(parts[2])
	if err != nil || pat < 0 {
		return semver{}, fmt.Errorf("invalid semver patch %q", raw)
	}
	return semver{major: maj, minor: minVer, patch: pat, pre: pre}, nil
}
