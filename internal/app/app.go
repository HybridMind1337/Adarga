// Package app assembles all Adarga subsystems via explicit dependency injection
// (zero mutable globals) and orchestrates their concurrent errgroup lifecycle.
package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/api"
	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/config"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/detect"
	_ "github.com/hybridmind1337/adarga/internal/detect/host" // Register host integrity detector.
	detlog "github.com/hybridmind1337/adarga/internal/detect/log"
	_ "github.com/hybridmind1337/adarga/internal/detect/net" // Register L3/L4 & game detectors.
	"github.com/hybridmind1337/adarga/internal/discovery"
	"github.com/hybridmind1337/adarga/internal/firewall"
	"github.com/hybridmind1337/adarga/internal/fleet"
	"github.com/hybridmind1337/adarga/internal/forensics"
	"github.com/hybridmind1337/adarga/internal/intel"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
	"github.com/hybridmind1337/adarga/internal/learn"
	"github.com/hybridmind1337/adarga/internal/metrics"
	"github.com/hybridmind1337/adarga/internal/notify"
	"github.com/hybridmind1337/adarga/internal/notify/discord"
	"github.com/hybridmind1337/adarga/internal/notify/telegram"
	"github.com/hybridmind1337/adarga/internal/notify/webhook"
	"github.com/hybridmind1337/adarga/internal/protocol"
	"github.com/hybridmind1337/adarga/internal/respond"
	"github.com/hybridmind1337/adarga/internal/signature"
	"github.com/hybridmind1337/adarga/internal/store"
	"github.com/hybridmind1337/adarga/internal/updater"
	"github.com/hybridmind1337/adarga/internal/whitelist"
)

// Options injects runtime configuration and optional test overrides into App.
type Options struct {
	Version        string
	Config         config.Config
	Clock          clock.Clock
	Logger         *slog.Logger
	Discoverer     discovery.Discoverer
	CaptureSource  capture.Source
	Firewall       firewall.Backend
	RequireRootUID bool
}

// App owns the fully wired Adarga runtime graph.
type App struct {
	version   string
	cfg       config.Config
	clk       clock.Clock
	log       *slog.Logger
	startedAt time.Time

	st            *store.Store
	disc          discovery.Discoverer
	wl            *whitelist.List
	fwBackend     firewall.Backend
	guard         *firewall.Guard
	capSrc        capture.Source
	collector     *metrics.Collector
	learner       *learn.StoreEngine
	detectors     []detect.Detector
	coord         *respond.Engine
	intelEng      *intel.Engine
	recorder      *forensics.Recorder
	incRepo       *forensics.IncidentRepository
	notifier      notify.Notifier
	disp          *notify.Dispatcher
	control       *api.ControlServer
	metricsS      *api.MetricsServer
	upd           *updater.Client
	cfEsc         *respond.CloudflareEscalator
	upstreamEsc   *respond.UpstreamEscalator
	journal       *detlog.JournaldStream
	sshDet        *detlog.SSHDetector
	fleetCli      *fleet.Client
	geoShield     *respond.GeoShield
	sigExtractor  *signature.StatisticalExtractor
	conntrackSrc  *learn.ConntrackHandshakeSource
	warmup        *learn.PortWarmupTracker
	outboundPeers *learn.OutboundPeerTrust
	autoTuner     *learn.FeedbackAutoTuner

	invMu        sync.RWMutex
	inv          discovery.Inventory
	workloadProf discovery.WorkloadProfile
	manualPorts  map[uint16]struct{}
	host         notify.HostMeta
	samples      []capture.PacketSample
	baseSamples  []capture.PacketSample
	sampMu       sync.Mutex
	incMu        sync.Mutex
	recentIncs   []fleet.SharedIncident
	notifiedIncs map[string]struct{}
	dumpedPCAPs  map[string]struct{}
	incSeq       uint64
}

// New constructs and initializes the entire Adarga daemon runtime graph.
func New(ctx context.Context, opts Options) (*App, error) {
	a := initBaseApp(opts)

	st, err := store.Open(ctx, opts.Config.StorePath, store.Options{Clock: a.clk})
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	a.st = st

	if err := a.initDiscoveryAndWhitelist(ctx, opts); err != nil {
		_ = st.Close()
		return nil, err
	}
	if err := a.initProtectionPipeline(ctx, opts); err != nil {
		_ = st.Close()
		return nil, err
	}
	a.initAPIsAndUpdater(opts)
	return a, nil
}

func initBaseApp(opts Options) *App {
	clk := opts.Clock
	if clk == nil {
		clk = clock.NewReal()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	manualPorts := make(map[uint16]struct{}, len(opts.Config.ProtectedPorts))
	for _, p := range opts.Config.ProtectedPorts {
		if p > 0 {
			manualPorts[p] = struct{}{}
		}
	}
	return &App{
		version:       opts.Version,
		cfg:           opts.Config,
		clk:           clk,
		log:           logger,
		startedAt:     clk.Now().UTC(),
		detectors:     instantiateDetectors(),
		recorder:      forensics.NewRecorder(forensics.Options{OutputDir: opts.Config.ForensicsDir}),
		metricsS:      api.NewMetricsServer(opts.Config.MetricsAddr),
		geoShield:     respond.NewGeoShield(),
		sigExtractor:  signature.NewExtractor(),
		warmup:        learn.NewPortWarmupTracker(defaults.PortWarmupDuration),
		outboundPeers: learn.NewOutboundPeerTrust(defaults.OutboundPeerTrustTTL),
		manualPorts:   manualPorts,
		notifiedIncs:  make(map[string]struct{}),
		dumpedPCAPs:   make(map[string]struct{}),
	}
}

func (a *App) initDiscoveryAndWhitelist(ctx context.Context, opts Options) error {
	a.disc = opts.Discoverer
	if a.disc == nil {
		a.disc = discovery.NewAgent(discovery.Options{
			Docker: discovery.AutoDockerClient(),
			Logger: a.log,
		})
	}
	inv, err := a.disc.Snapshot(ctx)
	if err != nil {
		return fmt.Errorf("initial discovery failed: %w", err)
	}
	a.inv = inv
	a.host = buildHostMeta(inv)

	wl, err := whitelist.New(ctx, a.st, a.clk)
	if err != nil {
		return fmt.Errorf("init whitelist: %w", err)
	}
	if seedErr := wl.SeedFromInventory(ctx, inv); seedErr != nil {
		return fmt.Errorf("seed whitelist from discovery: %w", seedErr)
	}
	a.wl = wl
	return nil
}

func (a *App) initProtectionPipeline(ctx context.Context, opts Options) error {
	discordN := discord.New(discord.Config{
		CriticalURL:     opts.Config.Discord.CriticalURL,
		WarningURL:      opts.Config.Discord.WarningURL,
		InfoURL:         opts.Config.Discord.InfoURL,
		Hostname:        a.host.Hostname,
		Version:         a.version,
		UseLegacyEmbeds: opts.Config.Discord.LegacyEmbeds,
		Clock:           a.clk,
	})
	var sinks []notify.Notifier
	sinks = append(sinks, discordN)
	if tg := telegram.New(telegram.Config{
		BotToken: opts.Config.Telegram.BotToken,
		ChatID:   opts.Config.Telegram.ChatID,
		Hostname: a.host.Hostname,
	}); tg != nil {
		sinks = append(sinks, tg)
	}
	if wh := webhook.New(webhook.Config{
		URL:      opts.Config.Webhook.URL,
		Secret:   opts.Config.Webhook.Secret,
		Hostname: a.host.Hostname,
	}); wh != nil {
		sinks = append(sinks, wh)
	}
	a.notifier = notify.NewMulti(sinks...)
	a.disp = notify.NewDispatcher(notify.DispatcherOptions{
		Notifier:   a.notifier,
		Store:      a.st,
		Aggregator: notify.NewAggregator(a.host, 0, 0, 0),
		Clock:      a.clk,
		Logger:     a.log,
	})
	if _, loadErr := a.disp.LoadPending(ctx); loadErr != nil {
		a.log.WarnContext(ctx, "failed to load persisted critical alerts", "error", loadErr)
	}

	a.fwBackend = opts.Firewall
	if a.fwBackend == nil {
		a.fwBackend = selectFirewallBackend(ctx, a.log)
	}
	a.guard = firewall.NewGuard(a.fwBackend, a.wl, extractSSHPorts(a.inv))
	a.syncGameProtection(a.inv)
	if opts.Config.ObserveOnly || a.fwBackend == nil {
		a.guard.SetObserveOnly(true)
	}
	if ensureErr := a.guard.EnsureBase(ctx); ensureErr != nil {
		a.log.WarnContext(ctx, "firewall base setup failed; switching to observe-only mode", "error", ensureErr)
		a.guard.SetObserveOnly(true)
	}

	return a.initEngines(ctx, opts)
}

func (a *App) initEngines(ctx context.Context, opts Options) error {
	alertAdapter := &notify.RespondAlertAdapter{
		Meta:   a.host,
		Submit: a.disp.Submit,
	}
	coord, err := respond.NewEngine(respond.Options{
		Guard:     a.guard,
		Whitelist: a.wl,
		Store:     a.st,
		Clock:     a.clk,
		Logger:    a.log,
		Alerts:    alertAdapter,
	})
	if err != nil {
		return fmt.Errorf("init respond engine: %w", err)
	}
	if recErr := coord.ReconcileStartup(ctx); recErr != nil {
		a.log.WarnContext(ctx, "startup firewall reconcile warning", "error", recErr)
	}
	a.coord = coord
	a.syncGameProtection(a.inv)

	learner, err := learn.NewEngine(ctx, learn.Options{Store: a.st, Clock: a.clk})
	if err != nil {
		return fmt.Errorf("init learn engine: %w", err)
	}
	a.learner = learner
	a.conntrackSrc = learn.NewConntrackHandshakeSource(a.learner, a.clk)
	a.autoTuner = learn.NewFeedbackAutoTuner(ctx, a.st)
	a.wireSelfLearningHooks()
	if capErr := a.initCapture(ctx, opts); capErr != nil {
		return capErr
	}

	a.intelEng = intel.NewEngine(intel.Config{
		GeoIPASNPath:     opts.Config.GeoIPASNPath,
		GeoIPCountryPath: opts.Config.GeoIPCountryPath,
		Whitelist:        a.wl,
		LocalSubnets:     a.inv.Network.LocalSubnets,
		Store:            a.st,
		Logger:           a.log,
	})
	if _, cacheErr := a.intelEng.LoadCache(ctx); cacheErr != nil {
		a.log.WarnContext(ctx, "threat intel cache load warning", "error", cacheErr)
	}
	a.incRepo = forensics.NewIncidentRepository(a.st)
	a.initOptionalIntegrations(opts)
	return nil
}

func (a *App) initCapture(ctx context.Context, opts Options) error {
	a.capSrc = opts.CaptureSource
	if a.capSrc == nil && a.inv.Network.PrimaryInterface != "" {
		forceGeneric := opts.Config.ForceGenericXDP
		prof := discovery.SummarizeWorkloads(a.inv)
		if !forceGeneric && (prof.TotalGameServers > 0 || len(opts.Config.ProtectedPorts) > 0) {
			if drv, isVirt := capture.IsVirtNICDriver(a.inv.Network.PrimaryInterface); isVirt {
				forceGeneric = true
				a.log.InfoContext(ctx, "using generic XDP on paravirtualized NIC game host to avoid NIC RX queue reset",
					"iface", a.inv.Network.PrimaryInterface, "driver", drv, "game_servers", prof.TotalGameServers)
			}
		}
		opened, capErr := capture.Open(ctx, capture.Options{
			Interface:       a.inv.Network.PrimaryInterface,
			ForceGenericXDP: forceGeneric,
			ForceAFPacket:   opts.Config.ForceAFPacket,
			Clock:           a.clk,
			Logger:          a.log,
		})
		if capErr != nil {
			a.log.WarnContext(ctx, "packet capture unavailable; continuing with log and host detectors", "error", capErr)
		} else {
			a.capSrc = opened
		}
	}
	if a.capSrc != nil {
		col, colErr := metrics.NewCollector(a.capSrc, a.clk)
		if colErr != nil {
			return fmt.Errorf("init metrics collector: %w", colErr)
		}
		a.collector = col
	}
	return nil
}

func (a *App) initOptionalIntegrations(opts Options) {
	a.cfEsc = respond.NewCloudflareEscalator(
		opts.Config.Cloudflare.APIToken,
		opts.Config.Cloudflare.ZoneID,
		"",
		nil,
	)
	a.upstreamEsc = respond.NewUpstreamEscalator(respond.UpstreamConfig{
		HetznerToken:      opts.Config.Upstream.HetznerToken,
		HetznerFirewallID: opts.Config.Upstream.HetznerFirewallID,
		ExaBGPPipePath:    opts.Config.Upstream.ExaBGPPipePath,
		BGPCommunity:      opts.Config.Upstream.BGPCommunity,
		ScrubWebhookURL:   opts.Config.Upstream.ScrubWebhookURL,
		ScrubWebhookKey:   opts.Config.Upstream.ScrubWebhookKey,
		HostPublicIP:      a.host.HostIP,
	})
	for _, det := range a.detectors {
		if sd, ok := det.(*detlog.SSHDetector); ok {
			a.sshDet = sd
			break
		}
	}
	if a.sshDet != nil && hasJournaldLog(a.inv) {
		a.journal = detlog.NewJournaldStream("ssh", "sshd")
	}

	nodeName := opts.Config.Fleet.NodeName
	if nodeName == "" {
		nodeName = a.host.Hostname
	}
	syncInterval := time.Duration(opts.Config.Fleet.SyncInterval) * time.Second
	a.fleetCli = fleet.NewClient(fleet.ClientOptions{
		HubURL:           opts.Config.Fleet.HubURL,
		Token:            opts.Config.Fleet.Token,
		NodeName:         nodeName,
		Group:            opts.Config.Fleet.Group,
		HostIP:           a.host.HostIP,
		Version:          a.version,
		ShareBans:        opts.Config.Fleet.ShareBans,
		SyncInterval:     syncInterval,
		StatusFn:         a.Status,
		MetricsFn:        a.metricsS.Snapshot,
		ServicesFn:       a.fleetServicesSnapshot,
		WorkloadFn:       a.fleetWorkloadSnapshot,
		IncidentsFn:      a.fleetIncidentsSnapshot,
		ApplyWhitelistFn: a.applyFleetWhitelist,
		ApplyGeoShieldFn: a.applyFleetGeoShield,
		UploadPCAPFn:     a.readLatestForensicsPCAP,
		NotifyTestFn:     a.triggerFleetNotifyTest,
		UpdateFn:         a.triggerUpdate,
		SetObserveFn:     a.guard.SetObserveOnly,
		Coordinator:      a.coord,
		Clock:            a.clk,
		Logger:           a.log,
	})
}

func (a *App) fleetServicesSnapshot() []fleet.NodeService {
	a.invMu.RLock()
	svcs := a.inv.Services
	a.invMu.RUnlock()

	out := make([]fleet.NodeService, 0, len(svcs))
	for i := range svcs {
		s := &svcs[i]
		out = append(out, fleet.NodeService{
			ID:        s.ID,
			Port:      s.Port,
			Transport: s.Transport.String(),
			Protocol:  s.Protocol.String(),
			Process:   s.Process,
			Container: s.Container,
			Confirmed: s.Confirmed,
		})
	}
	return out
}

func (a *App) syncGameProtection(inv discovery.Inventory) {
	prof := discovery.SummarizeWorkloads(inv)
	a.invMu.Lock()
	a.workloadProf = prof
	a.invMu.Unlock()

	ports := prof.ProtectedGamePorts()
	if len(a.cfg.ProtectedPorts) > 0 {
		ports = append(ports, a.cfg.ProtectedPorts...)
	}
	if a.guard != nil {
		a.guard.SetGamePorts(ports)
	}
	if a.coord != nil {
		a.coord.SetDisableSubnetExpansion(prof.TotalGameServers > 0 || len(a.cfg.ProtectedPorts) > 0 || a.cfg.DisableSubnetExpansion)
	}
}

func (a *App) fleetWorkloadSnapshot() *fleet.NodeWorkload {
	a.invMu.RLock()
	prof := a.workloadProf
	a.invMu.RUnlock()

	protectedPorts := len(prof.ProtectedGamePorts()) + len(a.cfg.ProtectedPorts)
	var protectedPlayers int
	var noSubnetExp bool
	if a.coord != nil {
		protectedPlayers = a.coord.ActiveProtectedPlayers()
		noSubnetExp = a.coord.SubnetExpansionDisabled()
	}
	now := a.clk.Now().UTC()
	const percentScale = 100
	var readinessPct, regulars int
	if a.learner != nil {
		readinessPct = int(a.learner.Readiness("host") * percentScale)
		regulars = a.learner.TrustedRegularsCount()
	}
	return &fleet.NodeWorkload{
		GameServers:             prof.TotalGameServers,
		ByProtocol:              prof.ByProtocol,
		VolumetricFloorPPS:      prof.VolumetricFloorPPS,
		EgressFloorPPS:          prof.EgressFloorPPS,
		ProtectedPorts:          protectedPorts,
		ProtectedPlayers:        protectedPlayers,
		SubnetExpansionDisabled: noSubnetExp,
		BaselineReadinessPct:    readinessPct,
		TrustedRegulars:         regulars,
		OutboundPeers:           a.outboundPeers.ActiveCount(now),
		WarmupPorts:             a.warmup.ActivePorts(now),
		AutoTuneAdjustments:     a.autoTuner.AdjustmentCount(),
	}
}

func (a *App) fleetIncidentsSnapshot() []fleet.SharedIncident {
	a.incMu.Lock()
	defer a.incMu.Unlock()
	if len(a.recentIncs) == 0 {
		return nil
	}
	out := make([]fleet.SharedIncident, len(a.recentIncs))
	copy(out, a.recentIncs)
	return out
}

func (a *App) applyFleetWhitelist(ctx context.Context, entries []fleet.WhitelistEntry) error {
	added := false
	for i := range entries {
		e := &entries[i]
		if _, exists := a.wl.ContainsAddr(e.Prefix.Addr()); !e.Prefix.IsValid() || exists {
			continue
		}
		if err := a.wl.Add(ctx, e.Prefix, fleet.FleetReasonPrefix+e.Reason); err != nil {
			continue
		}
		added = true
	}
	if added {
		return a.guard.SyncWhitelist(ctx)
	}
	return nil
}

func (a *App) triggerFleetNotifyTest(ctx context.Context) error {
	if a.notifier == nil {
		return nil
	}
	return a.notifier.Test(ctx, notify.ChannelInfo)
}

func hasJournaldLog(inv discovery.Inventory) bool {
	for _, src := range inv.Logs {
		if src.Format == discovery.LogFormatJournald {
			return true
		}
	}
	return false
}

func (a *App) initAPIsAndUpdater(opts Options) {
	execPath, execErr := os.Executable()
	if execErr != nil {
		execPath = ""
	}
	a.upd = updater.New(updater.Options{
		CurrentVersion: opts.Version,
		ManifestURL:    opts.Config.ReleaseURL,
		BinaryPath:     execPath,
		Store:          a.st,
	})
	a.control = api.NewControlServer(api.ControlDeps{
		SocketPath:     opts.Config.SocketPath,
		RequireRootUID: opts.RequireRootUID,
		Coordinator:    a.coord,
		Whitelist:      a.wl,
		SyncWhitelistFn: func(sCtx context.Context) error {
			return a.guard.SyncWhitelist(sCtx)
		},
		Incidents: a.incRepo,
		Notifier:  a.notifier,
		StatusFn:  a.Status,
		UpdateFn:  a.triggerUpdate,
		Logger:    a.log,
	})
}

// Status returns a live point-in-time operational summary for CLI and API.
func (a *App) Status(ctx context.Context) api.StatusSnapshot {
	fwName := "none"
	if a.fwBackend != nil {
		fwName = a.fwBackend.Name()
	}
	capMode, egMode := "none", "none"
	if a.capSrc != nil {
		capMode = a.capSrc.Mode().String()
		egMode = a.capSrc.EgressMode().String()
	}
	bans, banErr := a.coord.ListBans(ctx)
	if banErr != nil {
		bans = nil
	}
	now := a.clk.Now().UTC()
	m := a.metricsS.Snapshot()
	const percentScale = 100
	var readinessPct, regulars int
	if a.learner != nil {
		readinessPct = int(a.learner.Readiness("host") * percentScale)
		regulars = a.learner.TrustedRegularsCount()
	}
	return api.StatusSnapshot{
		Version:              a.version,
		Uptime:               now.Sub(a.startedAt),
		FirewallBackend:      fwName,
		CaptureMode:          capMode,
		EgressMode:           egMode,
		ObserveOnly:          a.guard.ObserveOnly(),
		ProtectionDisabled:   a.coord.IsDisabled(),
		ActiveBans:           len(bans),
		IngressPPS:           m.IngressPPS,
		IngressBPS:           m.IngressBPS,
		EgressPPS:            m.EgressPPS,
		DroppedPPS:           m.DroppedPPS,
		ActiveXDPFilters:     m.ActiveXDPFilters,
		ConntrackUtilization: m.ConntrackUtilization,
		ProtectedPlayers:     a.coord.ActiveProtectedPlayers(),
		BaselineReadinessPct: readinessPct,
		TrustedRegulars:      regulars,
		OutboundPeers:        a.outboundPeers.ActiveCount(now),
		AutoTuneAdjustments:  a.autoTuner.AdjustmentCount(),
		WarmupPorts:          a.warmup.ActivePorts(now),
		StartedAt:            a.startedAt,
	}
}

func instantiateDetectors() []detect.Detector {
	factories := detect.Factories()
	out := make([]detect.Detector, 0, len(factories))
	for _, f := range factories {
		out = append(out, f())
	}
	return out
}

func selectFirewallBackend(ctx context.Context, logger *slog.Logger) firewall.Backend {
	for _, b := range firewall.NewBackends() {
		ok, err := b.Available(ctx)
		if err == nil && ok {
			logger.InfoContext(ctx, "selected firewall backend", "backend", b.Name())
			return b
		}
	}
	logger.WarnContext(ctx, "no kernel firewall backend available; running in observe-only mode")
	return nil
}

func extractSSHPorts(inv discovery.Inventory) []uint16 {
	var ports []uint16
	for _, svc := range inv.Services {
		if svc.Protocol == protocol.ProtocolSSH && svc.Port > 0 {
			ports = append(ports, svc.Port)
		}
	}
	return ports
}

func buildHostMeta(inv discovery.Inventory) notify.HostMeta {
	ip := ""
	if len(inv.Network.HostIPs) > 0 {
		ip = inv.Network.HostIPs[0].String()
	}
	return notify.HostMeta{
		Hostname: inv.System.Hostname,
		HostIP:   ip,
	}
}
