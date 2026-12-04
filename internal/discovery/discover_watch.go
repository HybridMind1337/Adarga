package discovery

import (
	"context"
	"fmt"
	"time"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/discovery/probe"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func (a *Agent) runDockerEventLoop(ctx context.Context, triggers chan<- string) {
	delay := a.reconnectDelay
	reconnecting := false

	for {
		if ctx.Err() != nil {
			return
		}

		if reconnecting {
			select {
			case <-ctx.Done():
				return
			case triggers <- "docker:reconnected":
			}
		}

		events := make(chan ContainerEvent, dockerEventChannelBuffer)
		done := make(chan error, 1)
		go func() {
			done <- a.docker.WatchEvents(ctx, events)
		}()

		err := forwardDockerEvents(ctx, events, done, triggers)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			a.logger.WarnContext(ctx, "docker events stream disconnected; reconnecting", "err", err, "backoff", delay)
		}

		reconnecting = true
		select {
		case <-ctx.Done():
			return
		case <-a.clk.After(delay):
		}
		delay = min(delay*2, defaults.RetryMaxDelay)
	}
}

func forwardDockerEvents(ctx context.Context, events <-chan ContainerEvent, done <-chan error, triggers chan<- string) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			return err
		case ev := <-events:
			select {
			case <-ctx.Done():
				return ctx.Err()
			case triggers <- "docker:" + ev.Action + ":" + ev.Name:
			}
		}
	}
}

// DiffInventory computes added and removed services between prev and cur.
func DiffInventory(prev, cur Inventory, trigger string) (InventoryDelta, bool) {
	prevMap := make(map[string]ServiceInfo, len(prev.Services))
	for _, s := range prev.Services {
		prevMap[s.ID] = s
	}
	curMap := make(map[string]ServiceInfo, len(cur.Services))
	for _, s := range cur.Services {
		curMap[s.ID] = s
	}

	var added, removed []ServiceInfo
	for id, s := range curMap {
		if _, existed := prevMap[id]; !existed {
			added = append(added, s)
		}
	}
	for id, s := range prevMap {
		if _, exists := curMap[id]; !exists {
			removed = append(removed, s)
		}
	}

	if len(added) == 0 && len(removed) == 0 {
		return InventoryDelta{Snapshot: cur, Trigger: trigger}, false
	}

	return InventoryDelta{
		Snapshot:        cur,
		AddedServices:   added,
		RemovedServices: removed,
		Trigger:         trigger,
	}, true
}

// mergeContainerHostBindings adds Docker/Pterodactyl published host ports as
// primary services (because XDP inspects packets on the host NIC before DNAT)
// and probes each newly discovered host IP:port binding.
func mergeContainerHostBindings(
	ctx context.Context,
	services []ServiceInfo,
	containers []ContainerInfo,
	reg *probe.Registry,
	cache map[string]probe.Result,
) []ServiceInfo {
	idxByID := make(map[string]int, len(services))
	for i, s := range services {
		idxByID[s.ID] = i
	}

	var toProbe []int
	for _, c := range containers {
		for _, binding := range c.Ports {
			if binding.HostPort == 0 {
				continue
			}
			id := FormatServiceID(binding.Transport, binding.HostPort)
			if idx, exists := idxByID[id]; exists {
				services[idx].Container = c.Name
				continue
			}

			svc := ServiceInfo{
				ID:        id,
				BindAddr:  binding.HostIP,
				Port:      binding.HostPort,
				Transport: binding.Transport,
				Protocol:  protocol.ProtocolUnknown,
				Container: c.Name,
			}
			newIdx := len(services)
			idxByID[id] = newIdx
			services = append(services, svc)
			if cache != nil {
				if cached, ok := cache[id]; ok {
					applyCachedProbe(&services[newIdx], cached)
					continue
				}
			}
			if reg != nil {
				toProbe = append(toProbe, newIdx)
			}
		}
	}
	probeServicesConcurrent(ctx, services, toProbe, reg, cache)

	return services
}

func pruneProbeCache(cache map[string]probe.Result, active []ServiceInfo) {
	live := make(map[string]struct{}, len(active))
	for _, s := range active {
		live[s.ID] = struct{}{}
	}
	for id := range cache {
		if _, ok := live[id]; !ok {
			delete(cache, id)
		}
	}
}

func emitDelta(ctx context.Context, updates chan<- InventoryDelta, delta InventoryDelta) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("discovery watch emit cancelled: %w", ctx.Err())
	case updates <- delta:
		return nil
	}
}

func waitOrTrigger(ctx context.Context, dockerTriggers <-chan string, tick <-chan time.Time) (string, error) {
	select {
	case <-ctx.Done():
		return "", fmt.Errorf("discovery watch stopped: %w", ctx.Err())
	case trigger := <-dockerTriggers:
		return trigger, nil
	case <-tick:
		return "periodic", nil
	}
}
