package host

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func init() {
	detect.Register(func() detect.Detector { return NewIntegrityDetector() })
}

var allowedHighCPUProcs = []string{
	"adarga",
	"dockerd",
	"containerd",
	"wings",
	"java",
	"srcds_linux",
	"hlds_linux",
	"cs2",
	"RustDedicated",
	"worldserver",
	"authserver",
	"FXServer",
	"bedrock_server",
	"nginx",
	"apache2",
	"httpd",
	"caddy",
	"php-fpm",
	"node",
	"bun",
	"python3",
	"dotnet",
	"mysqld",
	"mariadbd",
	"postgres",
	"redis-server",
}

// IntegrityDetector diffs periodic HostSnapshots against a known-good baseline
// to detect signs of VPS compromise and outbound SMTP spam bursts.
type IntegrityDetector struct {
	mu          sync.Mutex
	paths       Paths
	baseline    *Snapshot
	lastCheck   time.Time
	highCPUStre map[int32]int
}

// NewIntegrityDetector constructs a host compromise detector using standard Linux paths.
func NewIntegrityDetector() *IntegrityDetector {
	return NewIntegrityDetectorWithPaths(DefaultPaths())
}

// NewIntegrityDetectorWithPaths constructs a host compromise detector targeting custom paths.
func NewIntegrityDetectorWithPaths(paths Paths) *IntegrityDetector {
	return &IntegrityDetector{
		paths:       paths,
		highCPUStre: make(map[int32]int),
	}
}

func (d *IntegrityDetector) Name() string              { return "host_integrity" }
func (d *IntegrityDetector) Category() detect.Category { return detect.CategoryHostCompromise }

// Evaluate implements detect.Detector: checks outbound SMTP/scan abuse on every
// tick and runs full host filesystem/process integrity checks every HostIntegrityInterval.
func (d *IntegrityDetector) Evaluate(ctx context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	findings := d.EvaluateEgressSMTP(snap.Traffic, snap.At)
	findings = append(findings, d.EvaluateEgressScan(snap.Traffic, snap.At)...)

	d.mu.Lock()
	due := d.lastCheck.IsZero() || snap.At.Sub(d.lastCheck) >= defaults.HostIntegrityInterval
	if due {
		d.lastCheck = snap.At
	}
	paths := d.paths
	d.mu.Unlock()

	if due {
		hostSnap := Collect(ctx, paths, snap.Inventory.Services)
		if !snap.At.IsZero() {
			hostSnap.CapturedAt = snap.At
		}
		findings = append(findings, d.EvaluateSnapshot(hostSnap)...)
	}
	return findings, nil
}

// EvaluateSnapshot records the first snapshot as baseline and returns findings
// for every unauthorized host modification or sustained rogue CPU spike thereafter.
func (d *IntegrityDetector) EvaluateSnapshot(cur Snapshot) []detect.Finding {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.baseline == nil {
		cp := cloneSnapshot(&cur)
		d.baseline = &cp
		return nil
	}

	findings := d.checkNewPorts(&cur)
	findings = append(findings, d.checkUsers(&cur)...)
	findings = append(findings, d.checkPersistence(&cur)...)
	findings = append(findings, d.checkSUID(&cur)...)
	findings = append(findings, d.checkCriticalBinaries(&cur)...)
	findings = append(findings, d.checkRogueCPU(&cur)...)
	return findings
}

func (d *IntegrityDetector) checkNewPorts(cur *Snapshot) []detect.Finding {
	var out []detect.Finding
	for port, proc := range cur.ListeningPorts {
		if _, known := d.baseline.ListeningPorts[port]; known || isAllowedHighCPU(proc) {
			continue
		}
		f := d.hostFinding(detect.SeverityWarning, fmt.Sprintf("port:%d", port),
			fmt.Sprintf("unexpected new listening port %d opened by process %q", port, proc), cur.CapturedAt)
		f.DstPort = port
		out = append(out, f)
	}
	return out
}

func (d *IntegrityDetector) checkUsers(cur *Snapshot) []detect.Finding {
	var out []detect.Finding
	for name, u := range cur.Users {
		prev, known := d.baseline.Users[name]
		if !known {
			sev := detect.SeverityWarning
			if u.UID == 0 || isInteractiveShell(u.Shell) {
				sev = detect.SeverityCritical
			}
			out = append(out, d.hostFinding(sev, "user:"+name,
				fmt.Sprintf("new system user %q added (uid=%d, shell=%s)", name, u.UID, u.Shell), cur.CapturedAt))
			continue
		}
		if prev.UID != 0 && u.UID == 0 {
			out = append(out, d.hostFinding(detect.SeverityCritical, "user:"+name,
				fmt.Sprintf("existing user %q escalated to UID 0 (root)", name), cur.CapturedAt))
		}
	}
	return out
}

func (d *IntegrityDetector) checkPersistence(cur *Snapshot) []detect.Finding {
	var out []detect.Finding
	for path, hash := range cur.PersistenceHashes {
		prevHash, known := d.baseline.PersistenceHashes[path]
		if !known {
			out = append(out, d.hostFinding(detect.SeverityCritical, "persist:"+path,
				fmt.Sprintf("new cron/systemd persistence file detected: %s", path), cur.CapturedAt))
		} else if prevHash != hash {
			out = append(out, d.hostFinding(detect.SeverityCritical, "persist:"+path,
				fmt.Sprintf("cron/systemd persistence file modified: %s", path), cur.CapturedAt))
		}
	}
	return out
}

func (d *IntegrityDetector) checkSUID(cur *Snapshot) []detect.Finding {
	var out []detect.Finding
	for path := range cur.SUIDFiles {
		if _, known := d.baseline.SUIDFiles[path]; !known {
			out = append(out, d.hostFinding(detect.SeverityCritical, "suid:"+path,
				fmt.Sprintf("new SUID/SGID binary detected: %s", path), cur.CapturedAt))
		}
	}
	return out
}

func (d *IntegrityDetector) checkCriticalBinaries(cur *Snapshot) []detect.Finding {
	var out []detect.Finding
	for path, hash := range cur.BinaryHashes {
		if prevHash, known := d.baseline.BinaryHashes[path]; known && prevHash != hash {
			out = append(out, d.hostFinding(detect.SeverityCritical, "binary:"+path,
				fmt.Sprintf("critical system binary SHA-256 modified: %s", path), cur.CapturedAt))
		}
	}
	return out
}

func (d *IntegrityDetector) checkRogueCPU(cur *Snapshot) []detect.Finding {
	active := make(map[int32]struct{}, len(cur.Processes))
	var out []detect.Finding

	for _, p := range cur.Processes {
		if p.CPUPercent < defaults.HostCPUAnomalyPercent || isAllowedHighCPU(p.Name) {
			continue
		}
		active[p.PID] = struct{}{}
		d.highCPUStre[p.PID]++
		if d.highCPUStre[p.PID] >= defaults.HostCPUAnomalyConsecutiveTicks {
			out = append(out, d.hostFinding(detect.SeverityWarning, fmt.Sprintf("proc:%d", p.PID),
				fmt.Sprintf("sustained high-CPU unrecognized process %q (pid=%d, cpu=%.1f%% for %d ticks)",
					p.Name, p.PID, p.CPUPercent, d.highCPUStre[p.PID]), cur.CapturedAt))
		}
	}

	for pid := range d.highCPUStre {
		if _, stillHigh := active[pid]; !stillHigh {
			delete(d.highCPUStre, pid)
		}
	}
	return out
}

func (d *IntegrityDetector) hostFinding(sev detect.Severity, svcID, summary string, at time.Time) detect.Finding {
	return detect.Finding{
		Detector:  d.Name(),
		Category:  detect.CategoryHostCompromise,
		Severity:  sev,
		ServiceID: svcID,
		Direction: protocol.DirectionIngress,
		Evidence: detect.Evidence{
			Observed:   1,
			Threshold:  1,
			Confidence: 1.0,
			Summary:    summary,
		},
		Timestamp: at,
	}
}

func isInteractiveShell(shell string) bool {
	s := strings.TrimSpace(shell)
	return s != "" && !strings.HasSuffix(s, "/nologin") && !strings.HasSuffix(s, "/false")
}

func isAllowedHighCPU(name string) bool {
	return slices.Contains(allowedHighCPUProcs, strings.ToLower(strings.TrimSpace(name)))
}

func cloneSnapshot(src *Snapshot) Snapshot {
	return Snapshot{
		CapturedAt:        src.CapturedAt,
		ListeningPorts:    maps.Clone(src.ListeningPorts),
		Users:             maps.Clone(src.Users),
		PersistenceHashes: maps.Clone(src.PersistenceHashes),
		SUIDFiles:         maps.Clone(src.SUIDFiles),
		BinaryHashes:      maps.Clone(src.BinaryHashes),
	}
}
