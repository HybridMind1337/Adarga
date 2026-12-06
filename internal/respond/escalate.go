package respond

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/incident"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/store"
)

// NormalizeBanPrefix canonicalizes pfx and enforces Adarga's minimum IPv6 ban
// granularity (/64) so attackers cannot evade bans via SLAAC privacy rotation.
func NormalizeBanPrefix(pfx netip.Prefix) netip.Prefix {
	pfx = netx.CanonicalPrefix(pfx)
	if !pfx.IsValid() {
		return pfx
	}
	if pfx.Addr().Is6() && pfx.Bits() > defaults.IPv6MinBanPrefixBits {
		return netip.PrefixFrom(pfx.Addr(), defaults.IPv6MinBanPrefixBits).Masked()
	}
	return pfx
}

// BanPrefixForAddr converts an offending IP address into its canonical ban unit
// (/32 for IPv4, /64 for IPv6).
func BanPrefixForAddr(addr netip.Addr) netip.Prefix {
	addr = netx.NormalizeAddr(addr)
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	if addr.Is6() {
		return netip.PrefixFrom(addr, defaults.IPv6MinBanPrefixBits).Masked()
	}
	return netip.PrefixFrom(addr, addr.BitLen())
}

type plannedTarget struct {
	prefix   netip.Prefix
	fallback []netip.Prefix // non-empty when prefix is an expanded IPv4 /24
}

func (e *Engine) handleFinding(ctx context.Context, f detect.Finding) ([]Decision, error) {
	now := e.clk.Now().UTC()
	inc := e.getOrOpenIncident(f, now)
	hooks := e.selfLearningHooks()

	if f.Category == detect.CategoryOverCapacity {
		return e.recordSingleDecision(ctx, inc, f, LevelOverCapacity, ActionOverCapacityAlert, f.ServiceID, time.Time{})
	}
	// Host integrity / compromise alerts are advisory-only and must never install
	// port-wide firewall shield rules against local services.
	if f.Category == detect.CategoryHostCompromise || f.Category == detect.CategoryConntrack {
		return e.recordSingleDecision(ctx, inc, f, LevelObserve, ActionObserve, f.ServiceID, time.Time{})
	}
	if f.Evidence.Confidence < defaults.BaselineConfidenceReady {
		return e.recordSingleDecision(ctx, inc, f, LevelObserve, ActionObserve, f.ServiceID, time.Time{})
	}
	if f.DstPort > 0 && hooks.PortWarmupCheck != nil && hooks.PortWarmupCheck(f.DstPort) {
		f.Evidence.Summary += " (shadow warm-up: learning new port baseline)"
		return e.recordSingleDecision(ctx, inc, f, LevelObserve, ActionObserve, f.ServiceID, time.Time{})
	}
	if hooks.AutoTuneScale != nil && f.Evidence.Threshold > 0 {
		if scale := hooks.AutoTuneScale(f.ServiceID, f.Detector); scale > 1.0 && f.Evidence.Observed < f.Evidence.Threshold*scale {
			f.Evidence.Summary += fmt.Sprintf(" (self-healed FP threshold %.2fx)", scale)
			return e.recordSingleDecision(ctx, inc, f, LevelObserve, ActionObserve, f.ServiceID, time.Time{})
		}
	}
	if f.Spoofed || len(f.Sources) == 0 {
		return e.applyShieldMode(ctx, inc, f, now)
	}

	return e.handlePerSourceFinding(ctx, inc, f, now)
}

func (e *Engine) handlePerSourceFinding(ctx context.Context, inc *incident.Incident, f detect.Finding, now time.Time) ([]Decision, error) {
	targets := e.planBanTargets(f, now)
	out := make([]Decision, 0, len(targets))

	for _, target := range targets {
		decs, circuitTripped, err := e.applyPlannedTarget(ctx, inc, f, target, now)
		if err != nil {
			return out, err
		}
		out = append(out, decs...)
		if circuitTripped {
			return out, nil
		}
	}

	return out, nil
}

// planBanTargets normalizes sources (IPv4 /32, IPv6 /64) and consolidates >=
// defaults.SubnetExpansionMinHosts distinct IPv4 hosts in the same /24 into a /24
// candidate — NEVER when f.Spoofed is true or disableSubnetExpansion is enabled.
// Proven active game players are skipped on traffic findings so live gameplay is
// never interrupted by false positives.
func (e *Engine) planBanTargets(f detect.Finding, now time.Time) []plannedTarget {
	limit := min(len(f.Sources), defaults.MaxFindingSources)
	v4By24 := make(map[netip.Prefix][]netip.Prefix)
	seen := make(map[netip.Prefix]struct{}, limit)
	var v6Targets []plannedTarget
	checkPlayerShield := f.Category != detect.CategorySSHBrute && f.Category != detect.CategoryWebBrute
	hooks := e.selfLearningHooks()

	for _, raw := range f.Sources[:limit] {
		ip := netx.NormalizeAddr(raw)
		if !ip.IsValid() {
			continue
		}
		if e.wl != nil {
			if _, ok := e.wl.ContainsAddr(ip); ok {
				continue
			}
		}
		if checkPlayerShield && e.isSelfLearningExempt(ip, now, hooks) {
			continue
		}

		pfx := BanPrefixForAddr(ip)
		if _, dup := seen[pfx]; dup {
			continue
		}
		seen[pfx] = struct{}{}

		if ip.Is6() {
			v6Targets = append(v6Targets, plannedTarget{prefix: pfx})
			continue
		}
		net24 := netip.PrefixFrom(ip, defaults.IPv4ExpansionPrefixBits).Masked()
		v4By24[net24] = append(v4By24[net24], pfx)
	}

	net24Keys := make([]netip.Prefix, 0, len(v4By24))
	for k := range v4By24 {
		net24Keys = append(net24Keys, k)
	}
	slices.SortFunc(net24Keys, netip.Prefix.Compare)

	out := make([]plannedTarget, 0, len(seen))
	for _, net24 := range net24Keys {
		hosts := v4By24[net24]
		if !f.Spoofed && !e.disableSubnetExpansion.Load() && len(hosts) >= defaults.SubnetExpansionMinHosts {
			out = append(out, plannedTarget{prefix: net24, fallback: hosts})
			continue
		}
		for _, host := range hosts {
			out = append(out, plannedTarget{prefix: host})
		}
	}
	return append(out, v6Targets...)
}

func (e *Engine) applyPlannedTarget(
	ctx context.Context,
	inc *incident.Incident,
	f detect.Finding,
	target plannedTarget,
	now time.Time,
) ([]Decision, bool, error) {
	if !e.banBudget.AllowN(now, 1) {
		shieldDecs, err := e.applyShieldMode(ctx, inc, f, now)
		return shieldDecs, true, err
	}

	res, err := e.mitigatePrefix(ctx, inc, f, target.prefix, now)
	if err != nil {
		return nil, false, err
	}
	if res.applied {
		return []Decision{res.decision}, false, nil
	}

	// If Guard rejected an expanded /24 (e.g. a whitelisted admin/host lives inside it),
	// fall back safely to individual /32 targets, each still validated by Guard.
	if len(target.fallback) > 0 && errors.Is(res.guardErr, firewall.ErrWhitelistedTarget) {
		var out []Decision
		for _, host := range target.fallback {
			if !e.banBudget.AllowN(now, 1) {
				shieldDecs, shieldErr := e.applyShieldMode(ctx, inc, f, now)
				return append(out, shieldDecs...), true, shieldErr
			}
			hostRes, hostErr := e.mitigatePrefix(ctx, inc, f, host, now)
			if hostErr != nil {
				return out, false, hostErr
			}
			if hostRes.applied {
				out = append(out, hostRes.decision)
			}
		}
		return out, false, nil
	}

	return nil, false, nil
}

type mitigateResult struct {
	decision Decision
	applied  bool
	guardErr error
}

func (e *Engine) mitigatePrefix(
	ctx context.Context,
	inc *incident.Incident,
	f detect.Finding,
	pfx netip.Prefix,
	now time.Time,
) (mitigateResult, error) {
	lvl, act, ttl := e.classifyPrefixEscalation(pfx, f, now)
	rule := firewall.Rule{
		ID:        e.nextID("ban"),
		Action:    firewall.ActionDrop,
		Direction: f.Direction,
		Prefix:    pfx,
		DstPort:   f.DstPort,
		Transport: f.Transport,
		TTL:       ttl,
		Reason:    f.Evidence.Summary,
		CreatedAt: now,
	}
	if lvl == LevelRateLimit {
		rule.Action = firewall.ActionRateLimit
		rule.RatePPS = defaultShieldRatePPS
		rule.Burst = defaultShieldBurst
	}

	if guardErr := e.guard.Apply(ctx, rule); guardErr != nil {
		e.logger.WarnContext(ctx, "firewall guard rejected rule", "target", pfx.String(), "err", guardErr)
		return mitigateResult{guardErr: guardErr}, nil
	}
	if err := e.persistBan(ctx, BanRecord{
		Rule:      rule,
		ServiceID: f.ServiceID,
		Detector:  f.Detector,
		ExpiresAt: rule.ExpiresAt(),
	}); err != nil {
		return mitigateResult{}, err
	}

	inc.Stats.BlockedCount++
	if inc.State == incident.StateOpen {
		_ = inc.Transition(incident.StateActive, now, "respond", act.String()+" applied") //nolint:errcheck // StateOpen->StateActive is always valid.
	}

	dec := Decision{
		ID:         e.nextID("dec"),
		IncidentID: inc.ID,
		Level:      lvl,
		Detector:   f.Detector,
		Evidence:   f.Evidence,
		Actions:    []ActionKind{act},
		Target:     pfx.String(),
		ExpiresAt:  rule.ExpiresAt(),
		Timestamp:  now,
	}
	if err := e.persistDecision(ctx, dec); err != nil {
		return mitigateResult{}, err
	}
	return mitigateResult{decision: dec, applied: true}, nil
}

func (e *Engine) applyShieldMode(ctx context.Context, inc *incident.Incident, f detect.Finding, now time.Time) ([]Decision, error) {
	var expires time.Time
	// Never install a blind port-wide rate-limit on UDP ports (protects multiplexed
	// game players) or on L7 HTTP/HTTPS web ports (protects normal browser page loads;
	// distributed L7 uses per-abuser IP bans + optional Cloudflare Under Attack Mode).
	// Port-wide TCP shield rate-limiting is restricted strictly to L4 TCP SYN floods.
	if f.DstPort > 0 && f.Transport == protocol.TransportTCP && f.Category == detect.CategorySYNFlood {
		rule := firewall.Rule{
			ID:        e.nextID("shield"),
			Action:    firewall.ActionRateLimit,
			Direction: f.Direction,
			DstPort:   f.DstPort,
			Transport: f.Transport,
			RatePPS:   defaultShieldRatePPS,
			Burst:     defaultShieldBurst,
			TTL:       defaults.ShieldModeTTL,
			Reason:    "shield mode: " + f.Evidence.Summary,
			CreatedAt: now,
		}
		if err := e.guard.Apply(ctx, rule); err != nil {
			e.logger.WarnContext(ctx, "shield rule rejected by safety guard", "port", f.DstPort, "err", err)
		} else {
			expires = rule.ExpiresAt()
		}
	}

	if inc.State == incident.StateOpen {
		_ = inc.Transition(incident.StateActive, now, "respond", "shield mode activated") //nolint:errcheck // StateOpen->StateActive is always valid.
	}
	return e.recordSingleDecision(ctx, inc, f, LevelShield, ActionShieldMode, f.ServiceID, expires)
}

func (e *Engine) classifyPrefixEscalation(pfx netip.Prefix, f detect.Finding, now time.Time) (lvl Level, act ActionKind, ttl time.Duration) {
	hist := e.offenses.Update(pfx, func(cur offenseHistory, exists bool) offenseHistory {
		if !exists || now.Sub(cur.lastSeen) > defaults.RepeatOffenderWindow {
			return offenseHistory{count: 1, lastSeen: now}
		}
		return offenseHistory{count: cur.count + 1, lastSeen: now}
	})

	if hist.count >= 2 {
		return LevelLongBan, ActionLongBan, defaults.LongBanTTL
	}
	if f.Severity == detect.SeverityCritical {
		return LevelTempBan, ActionTempBan, defaults.TempBanTTL
	}
	return LevelRateLimit, ActionRateLimit, defaults.RateLimitTTL
}

func (e *Engine) recordSingleDecision(
	ctx context.Context,
	inc *incident.Incident,
	f detect.Finding,
	lvl Level,
	act ActionKind,
	target string,
	expires time.Time,
) ([]Decision, error) {
	dec := Decision{
		ID:         e.nextID("dec"),
		IncidentID: inc.ID,
		Level:      lvl,
		Detector:   f.Detector,
		Evidence:   f.Evidence,
		Actions:    []ActionKind{act},
		Target:     target,
		ExpiresAt:  expires,
		Timestamp:  e.clk.Now().UTC(),
	}
	if err := e.persistDecision(ctx, dec); err != nil {
		return nil, err
	}
	return []Decision{dec}, nil
}

func (e *Engine) getOrOpenIncident(f detect.Finding, now time.Time) *incident.Incident {
	key := fmt.Sprintf("%s|%s|%d", f.ServiceID, f.Category.String(), f.DstPort)

	e.mu.Lock()
	defer e.mu.Unlock()

	if inc, ok := e.incidents[key]; ok && inc.State != incident.StateClosed {
		inc.RecordUpdate(now, f.Detector, f.Evidence.Summary)
		return inc
	}

	inc := incident.New(e.nextID("inc"), f, now, defaults.MaxTimelineEntries)
	e.incidents[key] = inc
	return inc
}

func (e *Engine) persistBan(ctx context.Context, rec BanRecord) error {
	if e.st == nil {
		return nil
	}
	return e.st.PutJSON(ctx, store.BucketBans, rec.Rule.ID, rec)
}

func (e *Engine) persistDecision(ctx context.Context, dec Decision) error {
	if e.st == nil {
		return nil
	}
	return e.st.PutJSON(ctx, store.BucketDecisions, dec.ID, dec)
}

func (e *Engine) isSelfLearningExempt(ip netip.Addr, now time.Time, hooks SelfLearningHooks) bool {
	if e.players.IsProtected(ip, now) {
		return true
	}
	if hooks.OutboundPeerCheck != nil && hooks.OutboundPeerCheck(ip) {
		return true
	}
	if hooks.TrustedRegularCheck != nil && hooks.TrustedRegularCheck(ip) {
		return true
	}
	return false
}

func (e *Engine) nextID(prefix string) string {
	n := e.seq.Add(1)
	return fmt.Sprintf("%s-%d-%d", prefix, e.clk.Now().UTC().UnixNano(), n)
}
