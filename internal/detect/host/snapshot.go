// Package host implements compromised-VPS integrity and abuse detectors:
// unexpected listening ports, new/UID-0 users, cron/systemd tampering, new SUID
// binaries, modified critical system binaries, rogue high-CPU processes, and
// outbound SMTP spam bursts.
package host

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/hybridmind1337/adarga/internal/discovery"
)

const (
	maxHashFileBytes  = 32 << 20 // 32 MiB cap when hashing system binaries/units
	minPasswdFields   = 7
	passwdFieldName   = 0
	passwdFieldUID    = 2
	passwdFieldShell  = 6
	maxDirScanEntries = 4096
)

// Paths configures filesystem roots inspected during host integrity collection.
type Paths struct {
	PasswdPath       string
	PersistenceFiles []string
	PersistenceDirs  []string
	SUIDScanDirs     []string
	CriticalBinaries []string
}

// DefaultPaths returns standard Linux host integrity locations.
func DefaultPaths() Paths {
	return Paths{
		PasswdPath:       "/etc/passwd",
		PersistenceFiles: []string{"/etc/crontab"},
		PersistenceDirs: []string{
			"/etc/cron.d",
			"/var/spool/cron/crontabs",
			"/etc/systemd/system",
		},
		SUIDScanDirs: []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"},
		CriticalBinaries: []string{
			"/usr/sbin/sshd",
			"/usr/bin/sudo",
			"/bin/login",
			"/usr/bin/passwd",
			"/bin/su",
			"/bin/sh",
			"/bin/bash",
		},
	}
}

// UserEntry captures one /etc/passwd account.
type UserEntry struct {
	Name  string
	UID   int
	Shell string
}

// ProcessSample captures one running process's CPU usage.
type ProcessSample struct {
	PID        int32
	Name       string
	CPUPercent float64
}

// Snapshot holds a point-in-time host integrity inventory for diffing.
type Snapshot struct {
	CapturedAt        time.Time
	ListeningPorts    map[uint16]string
	Users             map[string]UserEntry
	PersistenceHashes map[string]string
	SUIDFiles         map[string]struct{}
	BinaryHashes      map[string]string
	Processes         []ProcessSample
}

// Collect gathers a live HostSnapshot from paths, discovered services, and OS processes.
func Collect(ctx context.Context, paths Paths, services []discovery.ServiceInfo) Snapshot {
	snap := Snapshot{
		CapturedAt:        time.Now().UTC(),
		ListeningPorts:    make(map[uint16]string, len(services)),
		Users:             parsePasswdFile(paths.PasswdPath),
		PersistenceHashes: collectPersistenceHashes(paths.PersistenceFiles, paths.PersistenceDirs),
		SUIDFiles:         scanSUIDDirs(paths.SUIDScanDirs),
		BinaryHashes:      hashFiles(paths.CriticalBinaries),
		Processes:         collectProcesses(ctx),
	}
	for _, svc := range services {
		if svc.Container == "" {
			snap.ListeningPorts[svc.Port] = svc.Process
		}
	}
	return snap
}

func parsePasswdFile(path string) map[string]UserEntry {
	out := make(map[string]UserEntry)
	if path == "" {
		return out
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < minPasswdFields {
			continue
		}
		uid, uidErr := strconv.Atoi(parts[passwdFieldUID])
		if uidErr != nil {
			continue
		}
		out[parts[passwdFieldName]] = UserEntry{
			Name:  parts[passwdFieldName],
			UID:   uid,
			Shell: parts[passwdFieldShell],
		}
	}
	return out
}

func collectPersistenceHashes(files, dirs []string) map[string]string {
	out := hashFiles(files)
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for i, ent := range entries {
			if i >= maxDirScanEntries || ent.IsDir() {
				continue
			}
			full := filepath.Join(dir, ent.Name())
			if h, ok := sha256File(full); ok {
				out[full] = h
			}
		}
	}
	return out
}

func scanSUIDDirs(dirs []string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for i, ent := range entries {
			if i >= maxDirScanEntries || ent.IsDir() {
				continue
			}
			info, infoErr := ent.Info()
			if infoErr != nil {
				continue
			}
			if info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
				out[filepath.Join(dir, ent.Name())] = struct{}{}
			}
		}
	}
	return out
}

func hashFiles(paths []string) map[string]string {
	out := make(map[string]string, len(paths))
	for _, p := range paths {
		if h, ok := sha256File(p); ok {
			out[p] = h
		}
	}
	return out
}

func sha256File(path string) (string, bool) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, copyErr := io.Copy(h, io.LimitReader(f, maxHashFileBytes)); copyErr != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func collectProcesses(ctx context.Context) []ProcessSample {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil
	}
	out := make([]ProcessSample, 0, len(procs))
	for _, p := range procs {
		if ctx.Err() != nil {
			break
		}
		pct, cpuErr := p.CPUPercentWithContext(ctx)
		if cpuErr != nil || pct < 1.0 {
			continue
		}
		name, nameErr := p.NameWithContext(ctx)
		if nameErr != nil {
			name = "unknown"
		}
		out = append(out, ProcessSample{
			PID:        p.Pid,
			Name:       name,
			CPUPercent: pct,
		})
	}
	return out
}
