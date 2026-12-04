package log

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func init() {
	detect.Register(func() detect.Detector { return NewSSHDetector(0) })
}

const defaultSSHPort = 22

var sshFailPatterns = []*regexp.Regexp{
	regexp.MustCompile(`Failed (?:password|publickey|keyboard-interactive) for (?:invalid user )?\S+ from ([0-9a-fA-F:.]+)`),
	regexp.MustCompile(`Invalid user \S+ from ([0-9a-fA-F:.]+)`),
	regexp.MustCompile(`(?:Connection closed|Disconnected) (?:by|from) (?:authenticating|invalid) user \S+ ([0-9a-fA-F:.]+)`),
	regexp.MustCompile(`maximum authentication attempts exceeded for .* from ([0-9a-fA-F:.]+)`),
}

// SSHDetector parses sshd / auth.log / journald authentication failure lines
// and detects SSH brute-force attacks inside a bounded per-IP LRU.
type SSHDetector struct {
	mu      sync.Mutex
	sshPort uint16
	fails   lru.Store[netip.Addr, failWindow]
	tailers *tailerPool
}

// NewSSHDetector creates a bounded-memory SSH brute-force detector.
func NewSSHDetector(sshPort uint16) *SSHDetector {
	if sshPort == 0 {
		sshPort = defaultSSHPort
	}
	store, _ := lru.New[netip.Addr, failWindow](defaults.MaxKeyedRateLimitEntries, nil) //nolint:errcheck // Constant > 0.
	return &SSHDetector{
		sshPort: sshPort,
		fails:   store,
		tailers: newTailerPool(),
	}
}

func (d *SSHDetector) Name() string              { return "log_ssh_brute" }
func (d *SSHDetector) Category() detect.Category { return detect.CategorySSHBrute }

// Evaluate tails all discovered SSH auth logs in snap.Inventory and returns any
// triggered SSH brute-force findings (implements detect.Detector).
func (d *SSHDetector) Evaluate(_ context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	paths := make([]string, 0, len(snap.Inventory.Logs))
	for _, src := range snap.Inventory.Logs {
		if src.Format == discovery.LogFormatSSHAuth {
			paths = append(paths, src.Path)
		}
	}
	for _, svc := range snap.Inventory.Services {
		if svc.Protocol == protocol.ProtocolSSH && svc.Port > 0 {
			d.mu.Lock()
			d.sshPort = svc.Port
			d.mu.Unlock()
			break
		}
	}
	lines := d.tailers.ReadPaths(paths)
	if len(lines) == 0 {
		return nil, nil
	}
	return d.IngestLines(lines, snap.At), nil
}

// IngestLines parses raw sshd log lines and emits Findings for any IP exceeding
// defaults.SSHBruteMaxFailures within defaults.SSHBruteWindow.
func (d *SSHDetector) IngestLines(lines []string, at time.Time) []detect.Finding {
	d.mu.Lock()
	defer d.mu.Unlock()

	offenders := make(map[netip.Addr]int)
	for _, line := range lines {
		ip, ok := parseSSHFailureIP(line)
		if !ok || ip.IsLoopback() {
			continue
		}
		if cnt := bumpFailWindow(d.fails, ip, defaults.SSHBruteWindow, at); cnt >= defaults.SSHBruteMaxFailures {
			offenders[ip] = cnt
		}
	}

	if len(offenders) == 0 {
		return nil
	}

	sources, maxFails := topOffenders(offenders, defaults.MaxFindingSources)

	return []detect.Finding{{
		Detector:  d.Name(),
		Category:  detect.CategorySSHBrute,
		Severity:  detect.SeverityCritical,
		ServiceID: fmt.Sprintf("tcp:%d", d.sshPort),
		DstPort:   d.sshPort,
		Transport: protocol.TransportTCP,
		Direction: protocol.DirectionIngress,
		Sources:   sources,
		Spoofed:   false,
		Evidence: detect.Evidence{
			Metric:     metrics.MetricAuthFailRate,
			Observed:   float64(maxFails),
			Threshold:  defaults.SSHBruteMaxFailures,
			Confidence: 1.0,
			Summary:    fmt.Sprintf("SSH brute force from %d source(s) (up to %d auth failures in %s)", len(offenders), maxFails, defaults.SSHBruteWindow),
		},
		Timestamp: at,
	}}
}

func parseSSHFailureIP(line string) (netip.Addr, bool) {
	for _, re := range sshFailPatterns {
		m := re.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(m[1])
		if err != nil {
			continue
		}
		return netx.NormalizeAddr(ip), true
	}
	return netip.Addr{}, false
}
