package app

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/hybridmind1337/adarga/internal/api"
	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/fleet"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
)

const (
	telemetryTickInterval  = 1 * time.Second
	baselineSaveInterval   = 5 * time.Minute
	dailyReportInterval    = 24 * time.Hour
	maxBufferedSamplesTick = 256
	discoveryDeltaBuffer   = 4
	maxLocalRecentIncs     = 50
	maxIncidentTopSources  = 5
)

// Run starts all concurrent Adarga subsystems under errgroup and blocks until
// ctx is cancelled or a fatal component error occurs, then performs clean shutdown.
func (a *App) Run(ctx context.Context) error {
	defer a.shutdown(ctx)

	a.emitStartupNotifications(ctx)

	g, gCtx := errgroup.WithContext(ctx)

	g.Go(func() error { return a.disp.Run(gCtx) })
	g.Go(func() error { return a.control.ListenAndServe(gCtx) })
	g.Go(func() error { return a.metricsS.ListenAndServe(gCtx) })
	g.Go(func() error { return a.runDiscoveryWatch(gCtx) })
	g.Go(func() error { return a.runIntelRefresh(gCtx) })
	g.Go(func() error { return a.runTelemetryLoop(gCtx) })
	if a.capSrc != nil {
		g.Go(func() error { return a.runSampleCollector(gCtx) })
	}
	if a.journal != nil {
		g.Go(func() error {
			if err := a.journal.Run(gCtx); err != nil && gCtx.Err() == nil {
				a.log.WarnContext(gCtx, "journald stream ended", "error", err)
			}
			return nil
		})
	}
	if a.fleetCli != nil {
		g.Go(func() error { return a.fleetCli.Run(gCtx) })
	}

	return g.Wait()
}

func (a *App) emitStartupNotifications(ctx context.Context) {
	now := a.clk.Now().UTC()
	a.invMu.RLock()
	inv := a.inv
	a.invMu.RUnlock()

	if err := a.disp.Submit(ctx, notify.BuildDiscoverySummaryEvent(a.host, inv, now)); err != nil {
		a.log.WarnContext(ctx, "failed to enqueue discovery summary", "error", err)
	}
	if warn := a.guard.StartupWarning(); warn != "" {
		ev := notify.BuildLifecycleEvent(a.host, notify.EventKernelWarning, notify.ChannelWarning, "Adarga Startup Warning", warn, now)
		if err := a.disp.Submit(ctx, ev); err != nil {
			a.log.WarnContext(ctx, "failed to enqueue startup warning", "error", err)
		}
	}
}

func (a *App) runDiscoveryWatch(ctx context.Context) error {
	updates := make(chan discovery.InventoryDelta, discoveryDeltaBuffer)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case delta := <-updates:
				a.invMu.Lock()
				a.inv = delta.Snapshot
				a.invMu.Unlock()
				a.guard.SetSSHPorts(extractSSHPorts(delta.Snapshot))
				a.syncGameProtection(delta.Snapshot)
				a.intelEng.SetLocalSubnets(delta.Snapshot.Network.LocalSubnets)
				if err := a.wl.SeedFromInventory(ctx, delta.Snapshot); err != nil {
					a.log.WarnContext(ctx, "failed to refresh whitelist from inventory delta", "error", err)
				}
			}
		}
	}()
	if err := a.disc.Watch(ctx, updates); err != nil && ctx.Err() == nil {
		a.log.WarnContext(ctx, "discovery watch stopped", "error", err)
	}
	return nil
}

func (a *App) runIntelRefresh(ctx context.Context) error {
	ticker := time.NewTicker(defaults.IntelRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := a.intelEng.Refresh(ctx); err != nil {
				a.log.WarnContext(ctx, "periodic threat intel refresh had errors", "error", err)
			}
		}
	}
}

func (a *App) runSampleCollector(ctx context.Context) error {
	ch := make(chan capture.PacketSample, defaults.SampleChannelBuffer)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case s := <-ch:
				a.sampMu.Lock()
				if len(a.samples) < maxBufferedSamplesTick {
					a.samples = append(a.samples, s)
				}
				a.sampMu.Unlock()
			}
		}
	}()
	if err := a.capSrc.Samples(ctx, ch); err != nil && ctx.Err() == nil {
		a.log.WarnContext(ctx, "capture sample stream ended", "error", err)
	}
	return nil
}

func (a *App) runTelemetryLoop(ctx context.Context) error {
	tick := time.NewTicker(telemetryTickInterval)
	defer tick.Stop()
	saveTick := time.NewTicker(baselineSaveInterval)
	defer saveTick.Stop()
	dailyTick := time.NewTicker(dailyReportInterval)
	defer dailyTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			a.evaluateTick(ctx)
		case <-saveTick.C:
			if err := a.learner.Save(ctx); err != nil {
				a.log.WarnContext(ctx, "periodic baseline save failed", "error", err)
			}
		case <-dailyTick.C:
			a.emitDailyReport(ctx)
		}
	}
}

func (a *App) evaluateTick(ctx context.Context) {
	now := a.clk.Now().UTC()
	var traffic metrics.Snapshot
	if a.collector != nil {
		if polled, err := a.collector.Poll(ctx); err == nil {
			traffic = polled
		}
	}

	a.invMu.RLock()
	inv := a.inv
	a.invMu.RUnlock()

	a.sampMu.Lock()
	samples := a.samples
	a.samples = nil
	a.sampMu.Unlock()

	a.observeActiveGamePlayers(inv, traffic, now)

	snap := detect.Snapshot{
		At:        now,
		Traffic:   traffic,
		Samples:   samples,
		Inventory: inv,
		Baseline:  a.learner,
	}

	var allFindings []detect.Finding
	for _, det := range a.detectors {
		findings, err := det.Evaluate(ctx, snap)
		if err != nil {
			a.log.WarnContext(ctx, "detector evaluation error", "detector", det.Name(), "error", err)
			continue
		}
		allFindings = append(allFindings, findings...)
	}
	if a.journal != nil && a.sshDet != nil {
		if jLines := a.journal.Drain(); len(jLines) > 0 {
			allFindings = append(allFindings, a.sshDet.IngestLines(jLines, now)...)
		}
	}

	confirmedAttack := hasConfidentFinding(allFindings)
	a.observeTrafficBaselines(traffic, now, confirmedAttack)

	if len(allFindings) > 0 {
		a.recordFleetIncidents(allFindings, now)
		if _, err := a.coord.Handle(ctx, allFindings); err != nil {
			a.log.WarnContext(ctx, "response coordinator error", "error", err)
		}
	}
	a.handleCloudflareEscalation(ctx, allFindings, now)

	a.publishMetrics(ctx, traffic)
}

func (a *App) observeActiveGamePlayers(inv discovery.Inventory, traffic metrics.Snapshot, now time.Time) {
	if a.coord == nil || len(traffic.TopTalkers) == 0 {
		return
	}
	prof := discovery.SummarizeWorkloads(inv)
	manualPorts := make(map[uint16]struct{}, len(a.cfg.ProtectedPorts))
	for _, p := range a.cfg.ProtectedPorts {
		manualPorts[p] = struct{}{}
	}
	for i := range traffic.TopTalkers {
		t := &traffic.TopTalkers[i]
		if t.Direction != protocol.DirectionIngress || !t.SrcIP.IsValid() {
			continue
		}
		_, isManual := manualPorts[t.DstPort]
		isUDPGame := t.Transport == protocol.TransportUDP && (prof.IsGameUDPPort(t.DstPort) || isManual)
		isTCPGame := t.Transport == protocol.TransportTCP && (prof.IsGameTCPPort(t.DstPort) || isManual)
		if !isUDPGame && !isTCPGame {
			continue
		}
		if t.Packets >= uint64(defaults.MinSingleIPFloodPPS) {
			a.coord.RevokeActivePlayer(t.SrcIP)
			continue
		}
		if t.Packets >= 1 && t.Packets <= respond.MaxLegitPlayerPPS {
			a.coord.ObserveActivePlayer(t.SrcIP, now, isTCPGame)
		}
	}
}

func hasConfidentFinding(findings []detect.Finding) bool {
	for i := range findings {
		if findings[i].Evidence.Confidence >= defaults.BaselineConfidenceReady {
			return true
		}
	}
	return false
}

func (a *App) observeTrafficBaselines(traffic metrics.Snapshot, now time.Time, underAttack bool) {
	a.learner.Observe("host", metrics.MetricPPS, traffic.IngressPPS, now, underAttack)
	a.learner.Observe("host:egress", metrics.MetricPPS, traffic.EgressPPS, now, underAttack)
	a.learner.Observe("host", metrics.MetricICMPPPS, traffic.ICMPPPS, now, underAttack)
	for i := range traffic.Ports {
		pr := &traffic.Ports[i]
		if pr.Key.Direction != protocol.DirectionIngress || pr.Key.DstPort == 0 {
			continue
		}
		svcID := fmt.Sprintf("%s:%d", pr.Key.Transport.String(), pr.Key.DstPort)
		switch pr.Key.Transport {
		case protocol.TransportUDP:
			a.learner.Observe(svcID, metrics.MetricUDPPPS, pr.PPS, now, underAttack)
		case protocol.TransportTCP:
			a.learner.Observe(svcID, metrics.MetricSYNPPS, pr.SYNPPS, now, underAttack)
		case protocol.TransportAny, protocol.TransportICMP:
			continue
		}
	}
}

func (a *App) recordFleetIncidents(findings []detect.Finding, now time.Time) {
	a.incMu.Lock()
	defer a.incMu.Unlock()

	nodeName := a.cfg.Fleet.NodeName
	if nodeName == "" {
		nodeName = a.host.Hostname
	}
	for i := range findings {
		f := &findings[i]
		a.incSeq++
		topSrc := make([]string, 0, min(len(f.Sources), maxIncidentTopSources))
		for j := 0; j < len(f.Sources) && j < maxIncidentTopSources; j++ {
			topSrc = append(topSrc, f.Sources[j].String())
		}
		inc := fleet.SharedIncident{
			ID:          fmt.Sprintf("%s-%d-%d", nodeName, now.Unix(), a.incSeq),
			NodeName:    nodeName,
			Detector:    f.Detector,
			Category:    f.Category.String(),
			Severity:    f.Severity.String(),
			ServiceID:   f.ServiceID,
			DstPort:     f.DstPort,
			Observed:    f.Evidence.Observed,
			Baseline:    f.Evidence.Baseline,
			BaselineMAD: f.Evidence.BaselineMAD,
			Threshold:   f.Evidence.Threshold,
			Confidence:  f.Evidence.Confidence,
			Summary:     f.Evidence.Summary,
			TopSources:  topSrc,
			StartedAt:   now,
		}
		if len(f.Sources) > 0 && a.intelEng != nil {
			m := a.intelEng.Check(f.Sources[0])
			inc.Country = m.Country
			inc.ASN = m.ASN
			inc.ASOrg = m.ASOrg
		}
		a.recentIncs = append([]fleet.SharedIncident{inc}, a.recentIncs...)
		if len(a.recentIncs) > maxLocalRecentIncs {
			a.recentIncs = a.recentIncs[:maxLocalRecentIncs]
		}
	}
}

func (a *App) handleCloudflareEscalation(ctx context.Context, findings []detect.Finding, now time.Time) {
	if a.cfEsc == nil || !a.cfEsc.Enabled() || a.guard.ObserveOnly() || a.coord.IsDisabled() {
		return
	}
	for i := range findings {
		if findings[i].Category == detect.CategoryL7Flood {
			if err := a.cfEsc.EngageUnderAttack(ctx, now, defaults.ShieldModeTTL); err != nil {
				a.log.WarnContext(ctx, "cloudflare under_attack escalation failed", "error", err)
			}
			return
		}
	}
	if restored, err := a.cfEsc.RestoreIfExpired(ctx, now); err != nil {
		a.log.WarnContext(ctx, "cloudflare under_attack restore failed", "error", err)
	} else if restored {
		a.log.InfoContext(ctx, "cloudflare security level restored after fail-open TTL")
	}
}

func (a *App) publishMetrics(ctx context.Context, traffic metrics.Snapshot) {
	bans, banErr := a.coord.ListBans(ctx)
	if banErr != nil {
		bans = nil
	}
	var capStats capture.Stats
	if a.capSrc != nil {
		capStats = a.capSrc.Stats()
	}
	a.metricsS.Update(api.MetricsSnapshot{
		IngressPPS:            traffic.IngressPPS,
		IngressBPS:            traffic.IngressBPS,
		EgressPPS:             traffic.EgressPPS,
		EgressBPS:             traffic.EgressBPS,
		DroppedPPS:            traffic.DroppedPPS,
		ActiveBans:            len(bans),
		ActiveXDPFilters:      capStats.ActiveFilters,
		ObserveOnly:           a.guard.ObserveOnly(),
		ProtectionDisabled:    a.coord.IsDisabled(),
		CaptureSamplesEmitted: capStats.SamplesEmitted,
		CaptureSamplesDropped: capStats.SamplesDropped,
	})
}

func (a *App) emitDailyReport(ctx context.Context) {
	now := a.clk.Now().UTC()
	bans, banErr := a.coord.ListBans(ctx)
	if banErr != nil {
		bans = nil
	}
	rep := notify.DailyReport{
		PeriodStart: now.Add(-dailyReportInterval),
		PeriodEnd:   now,
		ActiveBans:  len(bans),
		Uptime:      now.Sub(a.startedAt),
	}
	if err := a.disp.Submit(ctx, notify.BuildDailyReportEvent(a.host, rep, now)); err != nil {
		a.log.WarnContext(ctx, "failed to submit daily report", "error", err)
	}
}

func (a *App) triggerUpdate(ctx context.Context) (string, error) {
	rel, avail, err := a.upd.Check(ctx)
	if err != nil {
		return "", err
	}
	if !avail {
		return fmt.Sprintf("already up to date (%s)", a.version), nil
	}
	if applyErr := a.upd.Apply(ctx, rel); applyErr != nil {
		return "", applyErr
	}
	return fmt.Sprintf("updated to %s; restart service to activate", rel.Manifest.Version), nil
}

func (a *App) shutdown(ctx context.Context) {
	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaults.ShutdownGracePeriod)
	defer cancel()

	if err := a.disp.FlushBans(shutCtx, true); err != nil {
		a.log.WarnContext(shutCtx, "shutdown ban flush failed", "error", err)
	}
	if err := a.learner.Save(shutCtx); err != nil {
		a.log.WarnContext(shutCtx, "shutdown baseline save failed", "error", err)
	}
	if a.capSrc != nil {
		if err := a.capSrc.Close(); err != nil {
			a.log.WarnContext(shutCtx, "capture close failed", "error", err)
		}
	}
	if a.st != nil {
		if err := a.st.Close(); err != nil {
			a.log.WarnContext(shutCtx, "store close failed", "error", err)
		}
	}
}
