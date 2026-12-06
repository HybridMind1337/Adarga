package log

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/kit/lru"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func init() {
	detect.Register(func() detect.Detector { return NewWebDetector(0, nil) })
}

const defaultWebPort = 443

// WebDetector parses Nginx/Apache access logs, resolves real client IPs strictly
// through TrustedCDN (preventing X-Forwarded-For spoofing), and detects both
// web login brute force (CategoryWebBrute) and L7 HTTP floods by IP, URL, and
// User-Agent (CategoryL7Flood).
type WebDetector struct {
	mu      sync.Mutex
	port    uint16
	cdn     *TrustedCDN
	brute   lru.Store[netip.Addr, failWindow]
	reqRate lru.Store[netip.Addr, failWindow]
	urlRate lru.Store[string, keyWindow]
	uaRate  lru.Store[string, keyWindow]
	tailers *tailerPool
}

// NewWebDetector constructs a bounded-memory web brute-force & L7 flood detector.
func NewWebDetector(port uint16, cdn *TrustedCDN) *WebDetector {
	if port == 0 {
		port = defaultWebPort
	}
	if cdn == nil {
		cdn = NewTrustedCDN()
	}
	brute, _ := lru.New[netip.Addr, failWindow](defaults.MaxKeyedRateLimitEntries, nil)   //nolint:errcheck // Constant > 0.
	reqRate, _ := lru.New[netip.Addr, failWindow](defaults.MaxKeyedRateLimitEntries, nil) //nolint:errcheck // Constant > 0.
	urlRate, _ := lru.New[string, keyWindow](defaults.MaxKeyedRateLimitEntries, nil)      //nolint:errcheck // Constant > 0.
	uaRate, _ := lru.New[string, keyWindow](defaults.MaxKeyedRateLimitEntries, nil)       //nolint:errcheck // Constant > 0.
	return &WebDetector{
		port:    port,
		cdn:     cdn,
		brute:   brute,
		reqRate: reqRate,
		urlRate: urlRate,
		uaRate:  uaRate,
		tailers: newTailerPool(),
	}
}

func (d *WebDetector) Name() string              { return "log_web" }
func (d *WebDetector) Category() detect.Category { return detect.CategoryL7Flood }

// Evaluate tails all discovered Nginx/Apache access logs in snap.Inventory and
// emits any triggered CategoryWebBrute or CategoryL7Flood findings (implements detect.Detector).
func (d *WebDetector) Evaluate(_ context.Context, snap detect.Snapshot) ([]detect.Finding, error) {
	paths := make([]string, 0, len(snap.Inventory.Logs))
	for _, src := range snap.Inventory.Logs {
		if src.Format == discovery.LogFormatNginxAccess || src.Format == discovery.LogFormatApacheAccess {
			paths = append(paths, src.Path)
		}
	}
	for _, svc := range snap.Inventory.Services {
		if (svc.Protocol == protocol.ProtocolHTTPS || svc.Protocol == protocol.ProtocolHTTP) && svc.Port > 0 {
			d.mu.Lock()
			d.port = svc.Port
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

// IngestLines evaluates new HTTP access log lines and returns any triggered
// CategoryWebBrute or CategoryL7Flood (per-IP, per-URL, or per-User-Agent) findings.
func (d *WebDetector) IngestLines(lines []string, at time.Time) []detect.Finding {
	d.mu.Lock()
	defer d.mu.Unlock()

	acc := webBatch{
		bruteOffenders:   make(map[netip.Addr]int),
		ipFloodOffenders: make(map[netip.Addr]int),
	}
	for _, line := range lines {
		d.processLine(line, at, &acc)
	}
	return d.buildBatchFindings(&acc, at)
}

type webBatch struct {
	bruteOffenders   map[netip.Addr]int
	ipFloodOffenders map[netip.Addr]int
	hotURL           string
	hotURLRec        keyWindow
	hotUA            string
	hotUARec         keyWindow
}

func (d *WebDetector) processLine(line string, at time.Time, acc *webBatch) {
	ev, ok := d.parseAccessLine(line)
	if !ok || ev.clientIP.IsLoopback() || ev.clientIP.IsPrivate() {
		return
	}

	if cnt := bumpFailWindow(d.reqRate, ev.clientIP, defaults.WebL7Window, at); cnt >= defaults.WebL7MaxRequestsPerMin {
		acc.ipFloodOffenders[ev.clientIP] = cnt
	}
	if ev.path != "" {
		rec := bumpKeyWindow(d.urlRate, ev.path, ev.clientIP, defaults.WebL7Window, at)
		if rec.count >= defaults.WebL7URLMaxRequestsPerMin && rec.count > acc.hotURLRec.count {
			acc.hotURL, acc.hotURLRec = ev.path, rec
		}
	}
	if ev.userAgent != "" && ev.userAgent != "-" {
		rec := bumpKeyWindow(d.uaRate, ev.userAgent, ev.clientIP, defaults.WebL7Window, at)
		if rec.count >= defaults.WebL7UAMaxRequestsPerMin && rec.count > acc.hotUARec.count {
			acc.hotUA, acc.hotUARec = ev.userAgent, rec
		}
	}
	if isAuthBruteAttempt(ev) {
		if cnt := bumpFailWindow(d.brute, ev.clientIP, defaults.WebBruteWindow, at); cnt >= defaults.WebBruteMaxFailures {
			acc.bruteOffenders[ev.clientIP] = cnt
		}
	}
}

func (d *WebDetector) buildBatchFindings(acc *webBatch, at time.Time) []detect.Finding {
	var findings []detect.Finding
	if len(acc.bruteOffenders) > 0 {
		findings = append(findings, d.buildFinding(
			detect.CategoryWebBrute, metrics.MetricAuthFailRate, acc.bruteOffenders,
			defaults.WebBruteMaxFailures, "web login brute force", defaults.WebBruteWindow, at,
		))
	}
	if len(acc.ipFloodOffenders) > 0 {
		findings = append(findings, d.buildFinding(
			detect.CategoryL7Flood, metrics.MetricHTTPReqRate, acc.ipFloodOffenders,
			defaults.WebL7MaxRequestsPerMin, "L7 HTTP request flood (per-IP)", defaults.WebL7Window, at,
		))
	}
	if acc.hotURL != "" {
		findings = append(findings, d.buildDimensionFinding(
			"URL", acc.hotURL, acc.hotURLRec, defaults.WebL7URLMaxRequestsPerMin, at,
		))
	}
	if acc.hotUA != "" {
		findings = append(findings, d.buildDimensionFinding(
			"User-Agent", acc.hotUA, acc.hotUARec, defaults.WebL7UAMaxRequestsPerMin, at,
		))
	}
	return findings
}

func (d *WebDetector) buildFinding(
	cat detect.Category,
	metric metrics.MetricID,
	offenders map[netip.Addr]int,
	threshold float64,
	label string,
	window time.Duration,
	at time.Time,
) detect.Finding {
	sources, maxVal := topOffenders(offenders, defaults.MaxFindingSources)
	return detect.Finding{
		Detector:  d.Name(),
		Category:  cat,
		Severity:  detect.SeverityCritical,
		ServiceID: fmt.Sprintf("tcp:%d", d.port),
		DstPort:   d.port,
		Transport: protocol.TransportTCP,
		Direction: protocol.DirectionIngress,
		Sources:   sources,
		Spoofed:   false,
		Evidence: detect.Evidence{
			Metric:     metric,
			Observed:   float64(maxVal),
			Threshold:  threshold,
			Confidence: 1.0,
			Summary:    fmt.Sprintf("%s from %d source(s) (up to %d events in %s)", label, len(offenders), maxVal, window),
		},
		Timestamp: at,
	}
}

func (d *WebDetector) buildDimensionFinding(
	dim string,
	value string,
	rec keyWindow,
	threshold float64,
	at time.Time,
) detect.Finding {
	// Only include individual IPs that personally exceeded WebL7DistributedMinPerIPReq
	// so normal visitors (e.g. 6 req/min Chrome users hitting "/") are NEVER banned
	// when a popular page or distributed botnet crosses the aggregate threshold.
	abusers := make(map[netip.Addr]int)
	for ip, cnt := range rec.sources {
		if cnt >= defaults.WebL7DistributedMinPerIPReq {
			abusers[ip] = cnt
		}
	}
	sources, _ := topOffenders(abusers, defaults.MaxFindingSources)
	return detect.Finding{
		Detector:  d.Name(),
		Category:  detect.CategoryL7Flood,
		Severity:  detect.SeverityCritical,
		ServiceID: fmt.Sprintf("tcp:%d", d.port),
		DstPort:   d.port,
		Transport: protocol.TransportTCP,
		Direction: protocol.DirectionIngress,
		Sources:   sources,
		Spoofed:   len(sources) == 0,
		Evidence: detect.Evidence{
			Metric:     metrics.MetricHTTPReqRate,
			Observed:   float64(rec.count),
			Threshold:  threshold,
			Confidence: 1.0,
			Summary:    fmt.Sprintf("L7 HTTP flood targeting %s %q (%d requests across %d IPs in %s)", dim, value, rec.count, len(rec.sources), defaults.WebL7Window),
		},
		Timestamp: at,
	}
}
