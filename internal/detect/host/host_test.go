package host_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	dethost "github.com/hybridmind1337/adarga/internal/detect/host"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestHostIntegrityDetectsCompromiseIndicatorsAndSMTPSpam(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	root := t.TempDir()

	passwdPath := filepath.Join(root, "passwd")
	cronDir := filepath.Join(root, "cron.d")
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(cronDir, 0o750); err != nil {
		t.Fatalf("mkdir cron.d: %v", err)
	}
	if err := os.MkdirAll(binDir, 0o750); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}

	sshdBin := filepath.Join(binDir, "sshd")
	if err := os.WriteFile(passwdPath, []byte("root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n"), 0o600); err != nil {
		t.Fatalf("write passwd: %v", err)
	}
	if err := os.WriteFile(sshdBin, []byte("legit-sshd-binary-v1"), 0o600); err != nil {
		t.Fatalf("write sshd: %v", err)
	}

	paths := dethost.Paths{
		PasswdPath:       passwdPath,
		PersistenceDirs:  []string{cronDir},
		SUIDScanDirs:     []string{binDir},
		CriticalBinaries: []string{sshdBin},
	}

	det := dethost.NewIntegrityDetector()

	// Baseline snapshot: no alerts on initial capture.
	baseSnap := dethost.Collect(ctx, paths, []discovery.ServiceInfo{{Port: 22, Process: "sshd"}})
	if initial := det.EvaluateSnapshot(baseSnap); len(initial) != 0 {
		t.Fatalf("expected 0 findings on initial baseline, got %+v", initial)
	}

	// Simulate compromise:
	// 1. Backdoor UID-0 user added to /etc/passwd
	if err := os.WriteFile(passwdPath, []byte("root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/sh\n"), 0o600); err != nil {
		t.Fatalf("tamper passwd: %v", err)
	}
	// 2. Malicious cron persistence dropped in cron.d
	if err := os.WriteFile(filepath.Join(cronDir, "xmrig"), []byte("* * * * * root /tmp/kworker\n"), 0o600); err != nil {
		t.Fatalf("write malicious cron: %v", err)
	}
	// 3. Critical sshd binary replaced (SHA-256 mismatch)
	if err := os.WriteFile(sshdBin, []byte("trojanized-sshd-binary"), 0o600); err != nil {
		t.Fatalf("tamper sshd: %v", err)
	}

	// 4. Unexpected new listening port 4444 + new SUID file + sustained high-CPU rogue miner.
	tampered := dethost.Collect(ctx, paths, []discovery.ServiceInfo{
		{Port: 22, Process: "sshd"},
		{Port: 4444, Process: "nc"},
	})
	tampered.SUIDFiles[filepath.Join(binDir, "rootshell")] = struct{}{}

	var lastFindings []detect.Finding
	for range defaults.HostCPUAnomalyConsecutiveTicks {
		tampered.Processes = []dethost.ProcessSample{
			{PID: 9999, Name: "xmrig", CPUPercent: 98.5},
			{PID: 1001, Name: "java", CPUPercent: 99.0}, // allowed game server -> must NOT alert!
		}
		lastFindings = det.EvaluateSnapshot(tampered)
	}

	wantSubstrings := []string{
		"listening port 4444",
		`user "backdoor"`,
		"persistence file detected",
		"SUID/SGID binary",
		"SHA-256 modified",
		`process "xmrig"`,
	}
	for _, want := range wantSubstrings {
		found := false
		for _, f := range lastFindings {
			if strings.Contains(f.Evidence.Summary, want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing expected compromise finding containing %q in %+v", want, lastFindings)
		}
	}
	for _, f := range lastFindings {
		if strings.Contains(f.Evidence.Summary, `"java"`) {
			t.Fatalf("allowlisted high-CPU process java should not be flagged: %+v", f)
		}
	}

	// 5. Outbound SMTP spam burst detection.
	smtpFindings := det.EvaluateEgressSMTP(metrics.Snapshot{
		Ports: []metrics.PortRate{{
			Key: metrics.PortKey{DstPort: 25, Transport: protocol.TransportTCP, Direction: protocol.DirectionEgress},
			PPS: 75.0,
		}},
	}, time.Now().UTC())
	if len(smtpFindings) != 1 || smtpFindings[0].Category != detect.CategoryEgressAbuse {
		t.Fatalf("EvaluateEgressSMTP got %+v, want 1 CategoryEgressAbuse finding", smtpFindings)
	}

	// 6. Outbound port scan detection: pure TCP SYN probes trigger, whereas
	//    100 outbound UDP/TCP reply packets to connected players/browsers MUST NOT.
	replyPorts := make([]metrics.PortRate, 0, 100)
	for i := range 100 {
		replyPorts = append(replyPorts,
			metrics.PortRate{
				Key: metrics.PortKey{DstPort: uint16(40000 + i), Transport: protocol.TransportUDP, Direction: protocol.DirectionEgress},
				PPS: 100.0,
			},
			metrics.PortRate{
				Key:    metrics.PortKey{DstPort: uint16(50000 + i), Transport: protocol.TransportTCP, Direction: protocol.DirectionEgress},
				PPS:    50.0,
				ACKPPS: 50.0,
			},
		)
	}
	if fp := det.EvaluateEgressScan(metrics.Snapshot{Ports: replyPorts}, time.Now().UTC()); len(fp) != 0 {
		t.Fatalf("outbound replies to 100 players/browsers must never trigger egress scan, got: %+v", fp)
	}

	scanPorts := make([]metrics.PortRate, 0, defaults.EgressScanDistinctTargetsThreshold)
	for i := range defaults.EgressScanDistinctTargetsThreshold {
		scanPorts = append(scanPorts, metrics.PortRate{
			Key:    metrics.PortKey{DstPort: uint16(1000 + i), Transport: protocol.TransportTCP, Direction: protocol.DirectionEgress},
			PPS:    2.0,
			SYNPPS: 2.0,
		})
	}
	scanFindings := det.EvaluateEgressScan(metrics.Snapshot{Ports: scanPorts}, time.Now().UTC())
	if len(scanFindings) != 1 || scanFindings[0].Category != detect.CategoryEgressAbuse {
		t.Fatalf("EvaluateEgressScan got %+v, want 1 CategoryEgressAbuse finding", scanFindings)
	}

	// 7. Verify detect.Detector Evaluate interface + HostIntegrityInterval cadence.
	var ifaceDet detect.Detector = dethost.NewIntegrityDetectorWithPaths(paths)
	t0 := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	baseEv, err := ifaceDet.Evaluate(ctx, detect.Snapshot{
		At:        t0,
		Inventory: discovery.Inventory{Services: []discovery.ServiceInfo{{Port: 22, Process: "sshd"}}},
	})
	if err != nil || len(baseEv) != 0 {
		t.Fatalf("baseline Evaluate = (%+v, %v), want empty", baseEv, err)
	}
	nextEv, err := ifaceDet.Evaluate(ctx, detect.Snapshot{
		At: t0.Add(defaults.HostIntegrityInterval),
		Inventory: discovery.Inventory{Services: []discovery.ServiceInfo{
			{Port: 22, Process: "sshd"},
			{Port: 5555, Process: "shell"},
		}},
	})
	if err != nil || len(nextEv) == 0 {
		t.Fatalf("interval Evaluate = (%+v, %v), want finding for port 5555", nextEv, err)
	}
}
