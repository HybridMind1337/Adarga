package app

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/fleet"
	"github.com/hybridmind1337/adarga/internal/forensics"
	"github.com/hybridmind1337/adarga/internal/incident"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
)

const (
	maxBaselineSampleRing = 512
	maxTrackedAlertIDs    = 512
	pcapSnapshotWindow    = 30 * time.Second
)

// recordBaselineSamples retains clean packet samples during non-attack ticks so
// signature.StatisticalExtractor can validate <= 1% false-positive ceilings.
func (a *App) recordBaselineSamples(samples []capture.PacketSample, underAttack bool) {
	if underAttack || len(samples) == 0 {
		return
	}
	a.sampMu.Lock()
	a.baseSamples = append(a.baseSamples, samples...)
	if len(a.baseSamples) > maxBaselineSampleRing {
		a.baseSamples = a.baseSamples[len(a.baseSamples)-maxBaselineSampleRing:]
	}
	a.sampMu.Unlock()
}

// applyStatisticalXDPSignatures synthesizes narrow offset+value+mask XDP drop
// filters for unknown/spoofed UDP floods when >= 80% recall and <= 1% FP hold.
func (a *App) applyStatisticalXDPSignatures(ctx context.Context, findings []detect.Finding, samples []capture.PacketSample) {
	if a.sigExtractor == nil || a.capSrc == nil || a.guard.ObserveOnly() || a.coord.IsDisabled() || len(samples) == 0 {
		return
	}
	a.sampMu.Lock()
	cleanBase := make([]capture.PacketSample, len(a.baseSamples))
	copy(cleanBase, a.baseSamples)
	a.sampMu.Unlock()

	seenPorts := make(map[uint16]struct{})
	for i := range findings {
		f := &findings[i]
		if f.Transport != protocol.TransportUDP || f.DstPort == 0 || f.Evidence.Confidence < defaults.BaselineConfidenceReady {
			continue
		}
		if f.Category != detect.CategoryUDPFlood && f.Category != detect.CategoryVolumetric && !f.Spoofed {
			continue
		}
		if _, dup := seenPorts[f.DstPort]; dup {
			continue
		}
		seenPorts[f.DstPort] = struct{}{}

		if flt, ok := a.sigExtractor.Extract(samples, cleanBase, f.DstPort, protocol.TransportUDP); ok {
			if err := a.capSrc.ApplyXDPFilter(ctx, flt); err != nil {
				a.log.WarnContext(ctx, "failed to install statistical XDP signature", "filter", flt.ID, "error", err)
			} else {
				a.log.InfoContext(ctx, "installed auto-synthesized XDP signature", "filter", flt.ID, "port", flt.DstPort, "clauses", flt.MatchCount)
			}
		}
	}
}

// evaluateThreatIntelTalkers flags active high-rate ingress talkers appearing in
// Spamhaus DROP or FireHOL level1 (always skipping whitelists and active players).
func (a *App) evaluateThreatIntelTalkers(traffic metrics.Snapshot, now time.Time) []detect.Finding {
	if a.intelEng == nil || len(traffic.TopTalkers) == 0 {
		return nil
	}
	var out []detect.Finding
	seen := make(map[netip.Addr]struct{})
	for i := range traffic.TopTalkers {
		t := &traffic.TopTalkers[i]
		if t.Direction != protocol.DirectionIngress || !t.SrcIP.IsValid() || t.Packets < defaults.MinIntelTalkerPPS {
			continue
		}
		if _, dup := seen[t.SrcIP]; dup {
			continue
		}
		if a.coord != nil && a.coord.IsActivePlayer(t.SrcIP, now) {
			continue
		}
		m := a.intelEng.Check(t.SrcIP)
		if !m.Matched {
			continue
		}
		seen[t.SrcIP] = struct{}{}
		feeds := make([]string, 0, len(m.Feeds))
		for _, fid := range m.Feeds {
			feeds = append(feeds, fid.String())
		}
		out = append(out, detect.Finding{
			Detector:  "intel_feed_active",
			Category:  detect.CategoryVolumetric,
			Severity:  detect.SeverityWarning,
			ServiceID: fmt.Sprintf("%s:%d", t.Transport.String(), t.DstPort),
			DstPort:   t.DstPort,
			Transport: t.Transport,
			Direction: protocol.DirectionIngress,
			Sources:   []netip.Addr{t.SrcIP},
			Evidence: detect.Evidence{
				Metric:     metrics.MetricPPS,
				Observed:   float64(t.Packets),
				Threshold:  float64(defaults.MinIntelTalkerPPS),
				Confidence: 1.0,
				Summary:    fmt.Sprintf("Active talker %s matched threat intel (%s) at %d pps", t.SrcIP, strings.Join(feeds, ","), t.Packets),
			},
			Timestamp: now,
		})
	}
	return out
}

// emitMitigationAlertsAndForensics wires live Discord/Telegram/Webhook alerts,
// aggregated ban summaries, persistent bbolt incident timelines, and automatic
// Wireshark PCAP dumps (plus optional Hub upload) for confirmed incidents.
func (a *App) emitMitigationAlertsAndForensics(
	ctx context.Context,
	findings []detect.Finding,
	decisions []respond.Decision,
	traffic metrics.Snapshot,
	now time.Time,
) {
	a.submitDecisionBanNotices(ctx, decisions, now)

	incByID := make(map[string]*detect.Finding)
	for i := range decisions {
		d := &decisions[i]
		if d.IncidentID == "" {
			continue
		}
		for j := range findings {
			if findings[j].Detector == d.Detector && findings[j].Evidence.Confidence >= defaults.BaselineConfidenceReady {
				incByID[d.IncidentID] = &findings[j]
				break
			}
		}
	}

	for incID, f := range incByID {
		if f.Severity < detect.SeverityWarning {
			continue
		}
		if !a.markIncidentOnce(a.notifiedIncs, incID) {
			continue
		}
		inc := incident.New(incID, *f, now, defaults.MaxTimelineEntries)
		inc.Stats.PeakPPS = uint64(max(traffic.IngressPPS, f.Evidence.Observed))
		inc.Stats.PeakBPS = uint64(max(traffic.IngressBPS, 0))

		pcapPath := a.captureIncidentPCAP(ctx, incID)
		if a.incRepo != nil {
			if saveErr := a.incRepo.Save(ctx, forensics.Record{Incident: *inc, PCAPPath: pcapPath}); saveErr != nil {
				a.log.WarnContext(ctx, "failed to persist forensic incident record", "id", incID, "error", saveErr)
			}
		}
		if a.disp != nil {
			srcs := a.enrichNotifySources(f.Sources)
			ev := notify.BuildIncidentEvent(a.host, inc, notify.EventIncidentOpen, f.Evidence.Summary, srcs, now)
			if err := a.disp.Submit(ctx, ev); err != nil {
				a.log.WarnContext(ctx, "failed to submit incident notification", "id", incID, "error", err)
			}
		}
	}
}

func (a *App) submitDecisionBanNotices(ctx context.Context, decisions []respond.Decision, now time.Time) {
	if a.disp == nil {
		return
	}
	for i := range decisions {
		d := &decisions[i]
		if len(d.Actions) == 0 {
			continue
		}
		act := d.Actions[0]
		if act != respond.ActionTempBan && act != respond.ActionLongBan && act != respond.ActionRateLimit {
			continue
		}
		ttl := max(d.ExpiresAt.Sub(now), 0)
		if err := a.disp.SubmitBan(ctx, notify.BanNotice{
			Target:   d.Target,
			Category: d.Detector,
			Reason:   d.Evidence.Summary,
			TTL:      ttl,
			At:       now,
		}); err != nil {
			a.log.WarnContext(ctx, "failed to submit ban notice", "target", d.Target, "error", err)
		}
	}
}

func (a *App) captureIncidentPCAP(ctx context.Context, incID string) string {
	if a.recorder == nil || !a.markIncidentOnce(a.dumpedPCAPs, incID) {
		return ""
	}
	var pkts []capture.RawPacket
	if a.capSrc != nil {
		if snap, err := a.capSrc.RawRingSnapshot(pcapSnapshotWindow); err == nil {
			pkts = snap
		}
	}
	if len(pkts) == 0 {
		return ""
	}
	outPath, count, err := a.recorder.DumpIncident(ctx, incID, pkts)
	if err != nil {
		a.log.WarnContext(ctx, "failed to dump incident PCAP", "id", incID, "error", err)
		return ""
	}
	a.log.InfoContext(ctx, "saved forensic incident PCAP", "id", incID, "path", outPath, "packets", count)

	if a.fleetCli != nil && outPath != "" {
		go a.uploadPCAPAsync(context.WithoutCancel(ctx), outPath)
	}
	return outPath
}

func (a *App) uploadPCAPAsync(parentCtx context.Context, path string) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil || len(raw) == 0 || len(raw) > fleet.MaxHubPCAPBytes {
		return
	}
	upCtx, cancel := context.WithTimeout(parentCtx, defaults.HTTPClientTimeout)
	defer cancel()
	if err := a.fleetCli.UploadPCAP(upCtx, filepath.Base(path), raw); err != nil {
		a.log.WarnContext(upCtx, "auto-upload incident PCAP to hub failed", "file", filepath.Base(path), "error", err)
	}
}

func (a *App) enrichNotifySources(sources []netip.Addr) []notify.SourceDetail {
	limit := min(len(sources), maxIncidentTopSources)
	out := make([]notify.SourceDetail, 0, limit)
	for i := range limit {
		sd := notify.SourceDetail{Addr: sources[i].String()}
		if a.intelEng != nil {
			m := a.intelEng.Check(sources[i])
			sd.ASN = m.ASN
			sd.ASOrg = m.ASOrg
		}
		out = append(out, sd)
	}
	return out
}

func (a *App) markIncidentOnce(set map[string]struct{}, id string) bool {
	a.incMu.Lock()
	defer a.incMu.Unlock()
	if _, exists := set[id]; exists {
		return false
	}
	if len(set) >= maxTrackedAlertIDs {
		clear(set)
	}
	set[id] = struct{}{}
	return true
}

func (a *App) wireSelfLearningHooks() {
	if a.coord == nil {
		return
	}
	a.coord.SetSelfLearningHooks(respond.SelfLearningHooks{
		PortWarmupCheck: func(port uint16) bool {
			return a.warmup.IsWarmingUp(port, a.clk.Now().UTC())
		},
		TrustedRegularCheck: func(ip netip.Addr) bool {
			if a.learner == nil {
				return false
			}
			rep, ok := a.learner.Reputation(ip)
			return ok && rep.ProvenPlayer && rep.TrustScore >= defaults.ReputationProvenPlayerThreshold
		},
		OutboundPeerCheck: func(ip netip.Addr) bool {
			return a.outboundPeers.IsTrusted(ip, a.clk.Now().UTC())
		},
		AutoTuneScale: func(serviceID, detector string) float64 {
			return a.autoTuner.Scale(serviceID, detector)
		},
		OnFalsePositive: func(ctx context.Context, serviceID, detector string) {
			scale := a.autoTuner.RecordFalsePositive(ctx, serviceID, detector, a.clk.Now().UTC())
			a.log.InfoContext(ctx, "self-healing FP auto-tune adjusted threshold scale",
				"service", serviceID, "detector", detector, "scale", scale)
		},
	})
}

func (a *App) markAddedPortsForWarmup(added []discovery.ServiceInfo) {
	if a.warmup == nil || len(added) == 0 {
		return
	}
	ports := make([]uint16, 0, len(added))
	for i := range added {
		if added[i].Port > 0 {
			ports = append(ports, added[i].Port)
		}
	}
	if len(ports) > 0 {
		a.warmup.MarkNewPorts(ports, a.clk.Now().UTC())
		a.log.Info("new service port(s) entered shadow warm-up learning window",
			"ports", ports, "duration", defaults.PortWarmupDuration)
	}
}

func (a *App) observeOutboundPeers(traffic metrics.Snapshot, now time.Time, underAttack bool) {
	if a.outboundPeers == nil || underAttack || len(traffic.TopTalkers) == 0 {
		return
	}
	for i := range traffic.TopTalkers {
		t := &traffic.TopTalkers[i]
		if t.Direction != protocol.DirectionEgress || !t.SrcIP.IsValid() {
			continue
		}
		a.outboundPeers.ObserveCleanEgress(t.SrcIP, t.Packets, now)
	}
}
