package discovery

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hybridmind1337/adarga/internal/discovery/probe"
	"github.com/hybridmind1337/adarga/internal/protocol"
)

func TestDockerClientEnforcesGETOnly(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := newDockerClientWithTransport(srv.URL, srv.Client().Transport)
	defer func() { _ = client.Close() }()

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req, err := http.NewRequestWithContext(context.Background(), method, srv.URL+"/containers/test/stop", http.NoBody)
		if err != nil {
			t.Fatalf("new request failed: %v", err)
		}
		resp, doErr := client.Do(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(doErr, ErrWriteMethodForbidden) {
			t.Fatalf("method %s: got err %v, want ErrWriteMethodForbidden", method, doErr)
		}
	}
}

func TestDockerClientNegotiatesVersionListsPterodactylAndStreamsEvents(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected non-GET method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/version":
			if _, err := w.Write([]byte(`{"ApiVersion":"1.47"}`)); err != nil {
				t.Errorf("write /version: %v", err)
			}
		case "/v1.47/containers/json":
			if _, err := w.Write([]byte(`[
				{
					"Id": "abc123",
					"Names": ["/mc-survival"],
					"Image": "ghcr.io/pterodactyl/yolks:java_21",
					"Labels": {"Service": "Pterodactyl"},
					"Ports": [{"IP": "0.0.0.0", "PrivatePort": 25565, "PublicPort": 25565, "Type": "tcp"}]
				},
				{
					"Id": "def456",
					"Names": ["/cs2-public"],
					"Image": "cm2network/cs2:latest",
					"Labels": {},
					"Ports": [{"IP": "0.0.0.0", "PrivatePort": 27015, "PublicPort": 27015, "Type": "udp"}]
				}
			]`)); err != nil {
				t.Errorf("write containers: %v", err)
			}
		case "/v1.47/events":
			if _, err := w.Write([]byte(`{"Action":"start","time":1750000000,"Actor":{"ID":"abc123","Attributes":{"name":"mc-survival"}}}` + "\n")); err != nil {
				t.Errorf("write events: %v", err)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newDockerClientWithTransport(srv.URL, srv.Client().Transport)
	defer func() { _ = client.Close() }()

	ver, err := client.NegotiateVersion(context.Background())
	if err != nil || ver != "1.47" {
		t.Fatalf("NegotiateVersion = (%q, %v), want 1.47", ver, err)
	}

	containers, err := client.ListContainers(context.Background())
	if err != nil || len(containers) != 2 {
		t.Fatalf("ListContainers = (%+v, %v), want 2", containers, err)
	}
	if !containers[0].Pterodactyl || containers[0].Name != "mc-survival" || len(containers[0].Ports) != 1 || containers[0].Ports[0].HostPort != 25565 {
		t.Fatalf("unexpected pterodactyl container: %+v", containers[0])
	}
	if containers[1].GameHint != protocol.ProtocolSource || containers[1].Ports[0].Transport != protocol.TransportUDP {
		t.Fatalf("unexpected cs2 container: %+v", containers[1])
	}

	events := make(chan ContainerEvent, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := client.WatchEvents(ctx, events); err != nil {
		t.Fatalf("WatchEvents failed: %v", err)
	}
	select {
	case ev := <-events:
		if ev.Action != "start" || ev.Name != "mc-survival" {
			t.Fatalf("unexpected event: %+v", ev)
		}
	default:
		t.Fatalf("expected streamed container event")
	}
}

type fakeReconnectDocker struct {
	containers []ContainerInfo
	watchCalls atomic.Int32
}

func (f *fakeReconnectDocker) NegotiateVersion(_ context.Context) (string, error) { return "1.47", nil }

func (f *fakeReconnectDocker) ListContainers(_ context.Context) ([]ContainerInfo, error) {
	return f.containers, nil
}

func (f *fakeReconnectDocker) WatchEvents(ctx context.Context, _ chan<- ContainerEvent) error {
	call := f.watchCalls.Add(1)
	if call == 1 {
		return errors.New("docker daemon restarted")
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeReconnectDocker) Close() error { return nil }

func TestDockerContainerHostBindingProbedAndWatchReconnects(t *testing.T) {
	t.Parallel()

	// Spin up a local HTTP responder representing a container's published host port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			buf := make([]byte, 128)
			if _, rErr := c.Read(buf); rErr == nil {
				if _, wErr := c.Write([]byte("HTTP/1.1 200 OK\r\nServer: panel-test\r\n\r\n")); wErr != nil {
					_ = c.Close()
					continue
				}
			}
			_ = c.Close()
		}
	}()

	hostAP := netip.MustParseAddrPort(ln.Addr().String())
	fakeDocker := &fakeReconnectDocker{
		containers: []ContainerInfo{
			{
				ID:          "ptero-1",
				Name:        "wings-web",
				Pterodactyl: true,
				Ports: []PortBinding{
					{
						HostIP:        hostAP.Addr(),
						HostPort:      hostAP.Port(),
						ContainerPort: 8080,
						Transport:     protocol.TransportTCP,
					},
				},
			},
		},
	}

	agent := NewAgent(Options{
		RootFS:         t.TempDir(),
		ProcRoot:       t.TempDir(), // empty /proc so service MUST come from Docker host binding!
		Docker:         fakeDocker,
		Probes:         probe.NewRegistry(probe.Deps{Timeout: 400 * time.Millisecond, RatePerSec: 100, Burst: 100}),
		PollInterval:   time.Hour,
		ReconnectDelay: 15 * time.Millisecond,
	})

	inv, err := agent.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}

	wantID := FormatServiceID(protocol.TransportTCP, hostAP.Port())
	found := false
	for _, s := range inv.Services {
		if s.ID == wantID && s.Container == "wings-web" && s.Confirmed && s.Protocol == protocol.ProtocolHTTP {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected Docker host port %s confirmed via active probe, got %+v", wantID, inv.Services)
	}

	// Verify Watch reconnects with backoff and emits a full snapshot on reconnect.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	updates := make(chan InventoryDelta, 4)

	watchDone := make(chan error, 1)
	go func() {
		watchDone <- agent.Watch(ctx, updates)
	}()

	select {
	case delta := <-updates:
		if delta.Trigger != "docker:reconnected" {
			t.Fatalf("got trigger %q, want docker:reconnected", delta.Trigger)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for docker reconnect full snapshot")
	}
}
