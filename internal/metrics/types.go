// Package metrics defines strongly typed traffic/log metric identifiers and
// rolling aggregation counters shared between capture, learning, and detection.
package metrics

import "fmt"

// MetricID identifies a tracked time-series metric without raw string keys.
type MetricID uint8

const (
	MetricUnknown MetricID = iota
	MetricPPS
	MetricBPS
	MetricSYNPPS
	MetricUDPPPS
	MetricICMPPPS
	MetricGameQueryPPS
	MetricConntrackRatio
	MetricAuthFailRate
	MetricHTTPReqRate
)

// String returns the canonical metric identifier.
func (m MetricID) String() string {
	switch m {
	case MetricPPS:
		return "pps"
	case MetricBPS:
		return "bps"
	case MetricSYNPPS:
		return "syn_pps"
	case MetricUDPPPS:
		return "udp_pps"
	case MetricICMPPPS:
		return "icmp_pps"
	case MetricGameQueryPPS:
		return "game_query_pps"
	case MetricConntrackRatio:
		return "conntrack_ratio"
	case MetricAuthFailRate:
		return "auth_fail_rate"
	case MetricHTTPReqRate:
		return "http_req_rate"
	default:
		return fmt.Sprintf("metric(%d)", uint8(m))
	}
}

// MarshalText serializes MetricID as text.
func (m MetricID) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText decodes MetricID from its canonical label.
func (m *MetricID) UnmarshalText(text []byte) error {
	switch string(text) {
	case "pps":
		*m = MetricPPS
	case "bps":
		*m = MetricBPS
	case "syn_pps":
		*m = MetricSYNPPS
	case "udp_pps":
		*m = MetricUDPPPS
	case "icmp_pps":
		*m = MetricICMPPPS
	case "game_query_pps":
		*m = MetricGameQueryPPS
	case "conntrack_ratio":
		*m = MetricConntrackRatio
	case "auth_fail_rate":
		*m = MetricAuthFailRate
	case "http_req_rate":
		*m = MetricHTTPReqRate
	case "", "unknown":
		*m = MetricUnknown
	default:
		return fmt.Errorf("unknown metric %q", string(text))
	}
	return nil
}
