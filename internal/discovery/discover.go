package discovery

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/discovery/probe"
	"github.com/hybridmind1337/adarga/internal/kit/clock"
)

const dockerEventChannelBuffer = 32

// Options configures the zero-config discovery Agent.
type Options struct {
	Clock          clock.Clock
	Logger         *slog.Logger
	Probes         *probe.Registry
	Docker         ContainerClient
	RootFS         string        // defaults to "/"
	ProcRoot       string        // defaults to "/proc" (injectable for Linux fixture tests)
	StatePath      string        // optional readable state.json path
	PollInterval   time.Duration // defaults to defaults.DiscoveryPollInterval
	ReconnectDelay time.Duration // initial Docker /events reconnect delay (defaults to RetryInitialDelay)
}

// Agent implements Discoverer by orchestrating system, network, firewall,
// active service probing (cached once per new service), container, log, and
// admin session discovery.
type Agent struct {
	clk            clock.Clock
	logger         *slog.Logger
	probes         *probe.Registry
	docker         ContainerClient
	rootFS         string
	procRoot       string
	statePath      string
	pollInterval   time.Duration
	reconnectDelay time.Duration

	probeMu    sync.Mutex
	probeCache map[string]probe.Result
}

// NewAgent constructs a Discoverer with injected dependencies.
func NewAgent(opts Options) *Agent {
	clk := opts.Clock
	if clk == nil {
		clk = clock.NewReal()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	probes := opts.Probes
	if probes == nil {
		probes = probe.NewRegistry(probe.Deps{Timeout: defaults.ProbeTimeout})
	}
	root := opts.RootFS
	if root == "" {
		root = "/"
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = defaults.DiscoveryPollInterval
	}
	reconnect := opts.ReconnectDelay
	if reconnect <= 0 {
		reconnect = defaults.RetryInitialDelay
	}

	return &Agent{
		clk:            clk,
		logger:         logger,
		probes:         probes,
		docker:         opts.Docker,
		rootFS:         root,
		procRoot:       opts.ProcRoot,
		statePath:      opts.StatePath,
		pollInterval:   poll,
		reconnectDelay: reconnect,
		probeCache:     make(map[string]probe.Result),
	}
}

// Snapshot performs a full zero-config discovery pass and optionally persists
// the human-readable state.json file.
func (a *Agent) Snapshot(ctx context.Context) (Inventory, error) {
	if err := ctx.Err(); err != nil {
		return Inventory{}, fmt.Errorf("discovery snapshot cancelled: %w", err)
	}

	netInfo, _ := detectNetwork()
	sysInfo := detectSystem(ctx)
	fwInfo := detectFirewall(ctx)

	var containers []ContainerInfo
	if a.docker != nil {
		list, err := a.docker.ListContainers(ctx)
		if err != nil {
			a.logger.WarnContext(ctx, "docker container discovery failed", "err", err)
		} else {
			containers = list
		}
	}

	a.probeMu.Lock()
	services := detectServices(ctx, a.procRoot, a.probes, a.probeCache)
	services = mergeContainerHostBindings(ctx, services, containers, a.probes, a.probeCache)
	EnrichGameWorkloads(services, containers)
	pruneProbeCache(a.probeCache, services)
	a.probeMu.Unlock()

	logs := DiscoverLogs(a.rootFS)
	authPaths := []string{
		filepath.Join(a.rootFS, "var", "log", "auth.log"),
		filepath.Join(a.rootFS, "var", "log", "secure"),
	}
	activeAdmins, suggestedAdmins := DetectAdminSessions(ctx, authPaths)

	inv := Inventory{
		DiscoveredAt:      a.clk.Now().UTC(),
		System:            sysInfo,
		Network:           netInfo,
		Firewall:          fwInfo,
		Services:          services,
		Containers:        containers,
		Logs:              logs,
		ActiveAdminIPs:    activeAdmins,
		SuggestedAdminIPs: suggestedAdmins,
	}

	if a.statePath != "" {
		if err := SaveState(a.statePath, inv); err != nil {
			a.logger.WarnContext(ctx, "failed to persist discovery state file", "path", a.statePath, "err", err)
		}
	}

	return inv, nil
}

// Watch emits live InventoryDelta notifications whenever periodic reconciliation
// or real-time Docker events detect added or removed services. On Docker daemon
// disconnect, Watch reconnects with exponential backoff and forces a full Snapshot.
func (a *Agent) Watch(ctx context.Context, updates chan<- InventoryDelta) error {
	prev, err := a.Snapshot(ctx)
	if err != nil {
		return err
	}

	dockerTriggers := make(chan string, dockerEventChannelBuffer)
	if a.docker != nil {
		go a.runDockerEventLoop(ctx, dockerTriggers)
	}

	ticker := time.NewTicker(a.pollInterval)
	defer ticker.Stop()

	for {
		trigger, waitErr := waitOrTrigger(ctx, dockerTriggers, ticker.C)
		if waitErr != nil {
			return waitErr
		}

		cur, snapErr := a.Snapshot(ctx)
		if snapErr != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("discovery watch snapshot cancelled: %w", ctx.Err())
			}
			a.logger.WarnContext(ctx, "discovery refresh failed", "trigger", trigger, "err", snapErr)
			continue
		}

		delta, changed := DiffInventory(prev, cur, trigger)
		prev = cur
		if !changed && trigger != "docker:reconnected" {
			continue
		}

		if emitErr := emitDelta(ctx, updates, delta); emitErr != nil {
			return emitErr
		}
	}
}

// AutoDockerClient attempts to open the local Docker Unix socket if present,
// returning nil without error when Docker is not installed on the VPS.
func AutoDockerClient() ContainerClient {
	if _, err := os.Stat(defaults.DockerSocketPath); err != nil {
		return nil
	}

	client, err := NewDockerClient(defaults.DockerSocketPath)
	if err != nil {
		return nil
	}

	return client
}
