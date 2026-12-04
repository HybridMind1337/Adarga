// Package intel implements cached threat-intelligence feeds (Spamhaus DROP v4/v6
// JSON, FireHOL level1, public-NIC-only bogons, Tor exit contextual flag) with
// strict whitelist/local-subnet precedence, offline bbolt caching, and optional
// TCP-handshake-verified AbuseIPDB reporting.
package intel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"

	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

var (
	// ErrInvalidFeedPayload is returned when a fetched threat-intel feed fails sanity
	// validation (e.g. HTML error page with HTTP 200 or fewer than MinValidEntries).
	ErrInvalidFeedPayload = errors.New("intel: fetched feed payload failed validation")

	// ErrUnverifiedHandshakeRequired is returned by AbuseIPDBReporter when called for
	// non-TCP traffic or unverified connections (preventing spoofed UDP reports).
	ErrUnverifiedHandshakeRequired = errors.New("intel: AbuseIPDB reporting requires a completed TCP handshake")
)

// FeedID identifies a threat intelligence feed source without raw strings.
type FeedID uint8

const (
	FeedSpamhausDropV4 FeedID = iota + 1
	FeedSpamhausDropV6
	FeedFireHOLLevel1
	FeedBogonV4
	FeedBogonV6
	FeedTorExits
)

// String returns the canonical feed name.
func (f FeedID) String() string {
	switch f {
	case FeedSpamhausDropV4:
		return "spamhaus_drop_v4"
	case FeedSpamhausDropV6:
		return "spamhaus_drop_v6"
	case FeedFireHOLLevel1:
		return "firehol_level1"
	case FeedBogonV4:
		return "bogon_v4"
	case FeedBogonV6:
		return "bogon_v6"
	case FeedTorExits:
		return "tor_exits"
	default:
		return fmt.Sprintf("feed(%d)", uint8(f))
	}
}

// MarshalText serializes FeedID as text.
func (f FeedID) MarshalText() ([]byte, error) { return []byte(f.String()), nil }

// UnmarshalText decodes FeedID from its canonical name.
func (f *FeedID) UnmarshalText(text []byte) error {
	switch string(text) {
	case "spamhaus_drop_v4":
		*f = FeedSpamhausDropV4
	case "spamhaus_drop_v6":
		*f = FeedSpamhausDropV6
	case "firehol_level1":
		*f = FeedFireHOLLevel1
	case "bogon_v4":
		*f = FeedBogonV4
	case "bogon_v6":
		*f = FeedBogonV6
	case "tor_exits":
		*f = FeedTorExits
	default:
		return fmt.Errorf("unknown intel feed %q", string(text))
	}
	return nil
}

// Match describes the threat-intelligence classification of an IP address.
// TorExit is strictly contextual and never causes Matched=true on its own.
type Match struct {
	Matched bool     `json:"matched"`
	Feeds   []FeedID `json:"feeds,omitempty"`
	TorExit bool     `json:"tor_exit"`
	ASN     uint32   `json:"asn,omitempty"`
	ASOrg   string   `json:"as_org,omitempty"`
	Country string   `json:"country,omitempty"`
}

// Lookup queries threat-intelligence tables and refreshes remote feeds.
type Lookup interface {
	Check(ip netip.Addr) Match
	CheckOnInterface(ip netip.Addr, isPublicInterface bool) Match
	Refresh(ctx context.Context) error
}

// Config configures feed URLs, precedence exemptions, HTTP client, and bbolt caching.
type Config struct {
	SpamhausV4URL    string
	SpamhausV6URL    string
	FireHOLURL       string
	TorExitURL       string
	GeoIPASNPath     string
	GeoIPCountryPath string
	MinValidEntries  int
	Whitelist        *whitelist.List
	LocalSubnets     []netip.Prefix
	Store            *store.Store
	HTTPClient       *http.Client
	Logger           *slog.Logger
}
