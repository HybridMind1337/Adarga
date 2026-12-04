package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/gaissmai/bart"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/store"
)

const (
	maxFeedResponseBytes = 16 << 20 // 16 MiB cap per downloaded feed

	maskSpamhausV4 uint8 = 1 << 0
	maskSpamhausV6 uint8 = 1 << 1
	maskFireHOL    uint8 = 1 << 2
	maskBogonV4    uint8 = 1 << 3
	maskBogonV6    uint8 = 1 << 4
	maskTorExit    uint8 = 1 << 5
)

type cachedFeed struct {
	Feed      FeedID    `json:"feed"`
	UpdatedAt time.Time `json:"updated_at"`
	Prefixes  []string  `json:"prefixes"`
}

// Engine maintains atomic CIDR lookup tables for threat intel, bogons, and Tor exits
// while enforcing strict whitelist/local-subnet precedence and offline bbolt caching.
type Engine struct {
	cfg    Config
	client *http.Client
	log    *slog.Logger

	mu        sync.RWMutex
	feeds     map[FeedID][]netip.Prefix
	locals    *bart.Table[struct{}]
	intel     *bart.Table[uint8]
	bogons    *bart.Table[uint8]
	torExit   *bart.Table[struct{}]
	asnDB     *MMDBReader
	countryDB *MMDBReader
}

// NewEngine constructs an intel Engine pre-seeded with built-in IANA bogon ranges
// and any caller-supplied local subnets. Call LoadCache at startup for offline resilience.
func NewEngine(cfg Config) *Engine {
	if cfg.SpamhausV4URL == "" {
		cfg.SpamhausV4URL = defaults.SpamhausDropV4URL
	}
	if cfg.SpamhausV6URL == "" {
		cfg.SpamhausV6URL = defaults.SpamhausDropV6URL
	}
	if cfg.FireHOLURL == "" {
		cfg.FireHOLURL = defaults.FireHOLLevel1URL
	}
	if cfg.TorExitURL == "" {
		cfg.TorExitURL = defaults.TorExitListURL
	}
	if cfg.MinValidEntries <= 0 {
		cfg.MinValidEntries = defaults.IntelMinValidEntries
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaults.HTTPClientTimeout}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	e := &Engine{
		cfg:    cfg,
		client: client,
		log:    logger,
		feeds:  make(map[FeedID][]netip.Prefix),
	}
	e.seedBogons()
	e.SetLocalSubnets(cfg.LocalSubnets)
	e.loadGeoIP(cfg.GeoIPASNPath, cfg.GeoIPCountryPath)
	e.rebuildTablesLocked()
	return e
}

func (e *Engine) loadGeoIP(asnPath, countryPath string) {
	if asnPath != "" {
		db, err := OpenMMDB(asnPath)
		if err != nil {
			e.log.Warn("GeoIP ASN database unavailable; ASN enrichment disabled", "path", asnPath, "error", err)
		} else {
			e.asnDB = db
		}
	}
	if countryPath != "" {
		db, err := OpenMMDB(countryPath)
		if err != nil {
			e.log.Warn("GeoIP Country database unavailable; country enrichment disabled", "path", countryPath, "error", err)
		} else {
			e.countryDB = db
		}
	}
}

// SetLocalSubnets atomically updates locally connected host/Docker subnets that
// always take precedence over threat intelligence and bogon feeds.
func (e *Engine) SetLocalSubnets(subnets []netip.Prefix) {
	t := new(bart.Table[struct{}])
	for _, p := range subnets {
		p = netx.CanonicalPrefix(p)
		if p.IsValid() && p.Bits() > 0 {
			t.Insert(p, struct{}{})
		}
	}
	e.mu.Lock()
	e.locals = t
	e.mu.Unlock()
}

// LoadCache restores the last known-good threat-intel feeds from bbolt so Adarga
// continues operating normally when starting without internet access.
func (e *Engine) LoadCache(ctx context.Context) (int, error) {
	if e.cfg.Store == nil {
		return 0, nil
	}
	loaded := 0
	for _, id := range []FeedID{FeedSpamhausDropV4, FeedSpamhausDropV6, FeedFireHOLLevel1, FeedTorExits} {
		var cf cachedFeed
		err := e.cfg.Store.GetJSON(ctx, store.BucketIntelCache, cacheKey(id), &cf)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return loaded, fmt.Errorf("load cached feed %s: %w", id, err)
		}
		prefixes := make([]netip.Prefix, 0, len(cf.Prefixes))
		for _, raw := range cf.Prefixes {
			if p, parseErr := netx.ParsePrefixOrAddr(raw); parseErr == nil {
				prefixes = append(prefixes, p)
			}
		}
		if len(prefixes) > 0 {
			e.mu.Lock()
			e.feeds[id] = prefixes
			e.mu.Unlock()
			loaded++
		}
	}
	if loaded > 0 {
		e.mu.Lock()
		e.rebuildTablesLocked()
		e.mu.Unlock()
	}
	return loaded, nil
}

// Refresh fetches, validates, caches in bbolt, and atomically swaps all configured
// remote threat-intel feeds. Individual feed failures retain their previous valid cache.
func (e *Engine) Refresh(ctx context.Context) error {
	specs := []struct {
		id     FeedID
		url    string
		parser func(io.Reader) ([]netip.Prefix, error)
	}{
		{FeedSpamhausDropV4, e.cfg.SpamhausV4URL, ParseSpamhausJSON},
		{FeedSpamhausDropV6, e.cfg.SpamhausV6URL, ParseSpamhausJSON},
		{FeedFireHOLLevel1, e.cfg.FireHOLURL, ParseNetset},
		{FeedTorExits, e.cfg.TorExitURL, ParseTorExitList},
	}

	var errs []error
	updated := false
	for _, sp := range specs {
		if sp.url == "" {
			continue
		}
		prefixes, err := e.fetchAndValidate(ctx, sp.id, sp.url, sp.parser)
		if err != nil {
			e.log.WarnContext(ctx, "threat intel feed refresh failed; keeping previous cache", "feed", sp.id.String(), "error", err)
			errs = append(errs, err)
			continue
		}
		e.mu.Lock()
		e.feeds[sp.id] = prefixes
		e.mu.Unlock()
		updated = true

		if e.cfg.Store != nil {
			if saveErr := e.saveCache(ctx, sp.id, prefixes); saveErr != nil {
				e.log.WarnContext(ctx, "failed to persist threat intel cache", "feed", sp.id.String(), "error", saveErr)
			}
		}
	}

	if updated {
		e.mu.Lock()
		e.rebuildTablesLocked()
		e.mu.Unlock()
	}
	return errors.Join(errs...)
}

// Check evaluates ip assuming traffic arrived on a public interface.
func (e *Engine) Check(ip netip.Addr) Match {
	return e.CheckOnInterface(ip, true)
}

// CheckOnInterface evaluates ip against threat intel, Tor exits, and (strictly when
// isPublicInterface is true) bogons. Whitelisted IPs and locally discovered subnets
// ALWAYS take precedence and return an empty Match.
func (e *Engine) CheckOnInterface(ip netip.Addr, isPublicInterface bool) Match {
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() {
		return Match{}
	}
	// Precedence #1: Whitelist always overrides threat intel & bogons.
	if e.cfg.Whitelist != nil {
		if _, protected := e.cfg.Whitelist.ContainsAddr(ip); protected {
			return Match{}
		}
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	// Precedence #2: Locally discovered host/Docker subnets always override FireHOL RFC1918 & bogons.
	if e.locals != nil {
		if _, isLocal := e.locals.Lookup(ip); isLocal {
			return Match{}
		}
	}

	var m Match
	if e.intel != nil {
		if mask, ok := e.intel.Lookup(ip); ok && mask != 0 {
			m.Matched = true
			appendMaskFeeds(&m.Feeds, mask)
		}
	}
	if isPublicInterface && e.bogons != nil {
		if mask, ok := e.bogons.Lookup(ip); ok && mask != 0 {
			m.Matched = true
			appendMaskFeeds(&m.Feeds, mask)
		}
	}
	if e.torExit != nil {
		if _, isTor := e.torExit.Lookup(ip); isTor {
			m.TorExit = true
			m.Feeds = append(m.Feeds, FeedTorExits)
		}
	}
	if e.asnDB != nil {
		if asn, org, ok := e.asnDB.LookupASN(ip); ok {
			m.ASN = asn
			m.ASOrg = org
		}
	}
	if e.countryDB != nil {
		if iso, ok := e.countryDB.LookupCountry(ip); ok {
			m.Country = iso
		}
	}
	return m
}

func (e *Engine) fetchAndValidate(ctx context.Context, id FeedID, url string, parser func(io.Reader) ([]netip.Prefix, error)) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build request for %s: %w", id, err)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", id, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s returned HTTP %d", ErrInvalidFeedPayload, id, resp.StatusCode)
	}
	prefixes, err := parser(io.LimitReader(resp.Body, maxFeedResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", id, err)
	}
	if len(prefixes) < e.cfg.MinValidEntries {
		return nil, fmt.Errorf("%w: %s yielded %d entries (< %d minimum)", ErrInvalidFeedPayload, id, len(prefixes), e.cfg.MinValidEntries)
	}
	return prefixes, nil
}

func (e *Engine) saveCache(ctx context.Context, id FeedID, prefixes []netip.Prefix) error {
	raw := make([]string, len(prefixes))
	for i, p := range prefixes {
		raw[i] = p.String()
	}
	return e.cfg.Store.PutJSON(ctx, store.BucketIntelCache, cacheKey(id), cachedFeed{
		Feed:      id,
		UpdatedAt: time.Now().UTC(),
		Prefixes:  raw,
	})
}

func (e *Engine) seedBogons() {
	var v4, v6 []netip.Prefix
	for _, raw := range defaults.BogonPrefixes() {
		p, err := netx.ParsePrefixOrAddr(raw)
		if err != nil {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	e.feeds[FeedBogonV4] = v4
	e.feeds[FeedBogonV6] = v6
}

func (e *Engine) rebuildTablesLocked() {
	intelTbl := new(bart.Table[uint8])
	bogonTbl := new(bart.Table[uint8])
	torTbl := new(bart.Table[struct{}])

	insertMask := func(tbl *bart.Table[uint8], prefixes []netip.Prefix, bit uint8) {
		for _, p := range prefixes {
			p = netx.CanonicalPrefix(p)
			if !p.IsValid() || p.Bits() == 0 {
				continue
			}
			cur, _ := tbl.Get(p)
			tbl.Insert(p, cur|bit)
		}
	}

	insertMask(intelTbl, e.feeds[FeedSpamhausDropV4], maskSpamhausV4)
	insertMask(intelTbl, e.feeds[FeedSpamhausDropV6], maskSpamhausV6)
	insertMask(intelTbl, e.feeds[FeedFireHOLLevel1], maskFireHOL)
	insertMask(bogonTbl, e.feeds[FeedBogonV4], maskBogonV4)
	insertMask(bogonTbl, e.feeds[FeedBogonV6], maskBogonV6)

	for _, p := range e.feeds[FeedTorExits] {
		p = netx.CanonicalPrefix(p)
		if p.IsValid() && p.Bits() > 0 {
			torTbl.Insert(p, struct{}{})
		}
	}

	e.intel = intelTbl
	e.bogons = bogonTbl
	e.torExit = torTbl
}

func appendMaskFeeds(dst *[]FeedID, mask uint8) {
	if mask&maskSpamhausV4 != 0 {
		*dst = append(*dst, FeedSpamhausDropV4)
	}
	if mask&maskSpamhausV6 != 0 {
		*dst = append(*dst, FeedSpamhausDropV6)
	}
	if mask&maskFireHOL != 0 {
		*dst = append(*dst, FeedFireHOLLevel1)
	}
	if mask&maskBogonV4 != 0 {
		*dst = append(*dst, FeedBogonV4)
	}
	if mask&maskBogonV6 != 0 {
		*dst = append(*dst, FeedBogonV6)
	}
}

func cacheKey(id FeedID) string {
	return "feed:" + id.String()
}
