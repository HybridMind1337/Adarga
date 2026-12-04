package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/logx"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

const (
	defaultAbuseIPDBEndpoint = "https://api.abuseipdb.com/api/v2/report"
	maxAbuseIPDBRespBytes    = 16 * 1024
)

// AbuseReport describes an optional AbuseIPDB submission.
// Only confirmed TCP abuse with a completed handshake is permitted.
type AbuseReport struct {
	IP               netip.Addr
	Transport        protocol.Transport
	HandshakeAssured bool
	Categories       string // Comma-separated AbuseIPDB category IDs (e.g. "18,22")
	Comment          string
}

// AbuseIPDBReporter optionally submits confirmed TCP abusers to AbuseIPDB when
// an API key is configured. When APIKey is empty, Report is a safe no-op.
type AbuseIPDBReporter struct {
	apiKey   string
	endpoint string
	client   *http.Client
}

// NewAbuseIPDBReporter constructs an optional AbuseIPDB reporter.
func NewAbuseIPDBReporter(apiKey, endpoint string, client *http.Client) *AbuseIPDBReporter {
	if endpoint == "" {
		endpoint = defaultAbuseIPDBEndpoint
	}
	if client == nil {
		client = &http.Client{Timeout: defaults.HTTPClientTimeout}
	}
	return &AbuseIPDBReporter{
		apiKey:   strings.TrimSpace(apiKey),
		endpoint: endpoint,
		client:   client,
	}
}

// Enabled reports whether an AbuseIPDB API key is configured.
func (r *AbuseIPDBReporter) Enabled() bool {
	return r != nil && r.apiKey != ""
}

// Report submits a confirmed TCP abuse report. Refuses UDP / unverified traffic
// so spoofed flood source IPs are never reported.
func (r *AbuseIPDBReporter) Report(ctx context.Context, rep AbuseReport) error {
	if !r.Enabled() {
		return nil
	}
	if rep.Transport != protocol.TransportTCP || !rep.HandshakeAssured {
		return fmt.Errorf("%w: transport=%s assured=%t", ErrUnverifiedHandshakeRequired, rep.Transport, rep.HandshakeAssured)
	}
	ip := netx.NormalizeAddr(rep.IP)
	if !ip.IsValid() || ip.IsPrivate() || ip.IsLoopback() {
		return fmt.Errorf("intel: refusing to report invalid or non-public IP %q", rep.IP)
	}

	form := url.Values{}
	form.Set("ip", ip.String())
	form.Set("categories", rep.Categories)
	form.Set("comment", rep.Comment)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("build abuseipdb request: %w", err)
	}
	req.Header.Set("Key", r.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := r.client.Do(req)
	if err != nil {
		return errors.New(logx.RedactString(fmt.Sprintf("abuseipdb post failed: %v", err)))
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAbuseIPDBRespBytes))
	if readErr != nil {
		body = nil
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return errors.New(logx.RedactString(fmt.Sprintf("abuseipdb HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))))
	}
	return nil
}
