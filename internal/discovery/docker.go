package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/hybridmind1337/adarga/internal/defaults"
)

const (
	dockerBaseHost        = "http://docker"
	maxDockerJSONBytes    = 8 << 20
	maxDockerEventLineLen = 64 << 10
)

var (
	// ErrWriteMethodForbidden is returned if any code path attempts a non-GET
	// request through Adarga's read-only Docker client.
	ErrWriteMethodForbidden = errors.New("discovery: docker client permits GET requests only")
	// ErrDockerUnavailable is returned when the Docker Unix socket does not exist.
	ErrDockerUnavailable = errors.New("discovery: docker socket unavailable")
)

// getOnlyTransport wraps an http.RoundTripper and unconditionally rejects every
// HTTP method other than GET at the transport layer.
type getOnlyTransport struct {
	base http.RoundTripper
}

func (t *getOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		return nil, fmt.Errorf("%w: rejected %s %s", ErrWriteMethodForbidden, req.Method, req.URL.Path)
	}

	return t.base.RoundTrip(req)
}

// DockerClient is a lightweight, strictly read-only stdlib HTTP client for the
// local Docker Engine Unix socket with dynamic /version API negotiation.
type DockerClient struct {
	baseURL    string
	httpClient *http.Client
	streamHTTP *http.Client

	mu         sync.RWMutex
	apiVersion string
}

// NewDockerClient creates a read-only DockerClient connected to socketPath
// (defaults to /var/run/docker.sock when empty).
func NewDockerClient(socketPath string) (*DockerClient, error) {
	if socketPath == "" {
		socketPath = defaults.DockerSocketPath
	}
	if _, err := os.Stat(socketPath); err != nil {
		return nil, fmt.Errorf("%w (%s): %w", ErrDockerUnavailable, socketPath, err)
	}

	dialer := &net.Dialer{Timeout: defaults.HTTPClientTimeout}
	unixTransport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}

	return newDockerClientWithTransport(dockerBaseHost, unixTransport), nil
}

// newDockerClientWithTransport builds a DockerClient over an arbitrary RoundTripper
// (still strictly wrapped in getOnlyTransport) for deterministic unit tests.
func newDockerClientWithTransport(baseURL string, base http.RoundTripper) *DockerClient {
	ro := &getOnlyTransport{base: base}

	return &DockerClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Transport: ro,
			Timeout:   defaults.HTTPClientTimeout,
		},
		streamHTTP: &http.Client{
			Transport: ro,
		},
	}
}

// Do executes a request through the read-only transport (only GET is permitted).
func (c *DockerClient) Do(req *http.Request) (*http.Response, error) {
	return c.httpClient.Do(req)
}

// NegotiateVersion queries GET /version and caches the daemon's API version.
func (c *DockerClient) NegotiateVersion(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/version", http.NoBody)
	if err != nil {
		return "", fmt.Errorf("build docker version request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("query docker /version: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("docker /version returned status %d", resp.StatusCode)
	}

	var payload struct {
		APIVersion string `json:"ApiVersion"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDockerJSONBytes)).Decode(&payload); err != nil {
		return "", fmt.Errorf("decode docker /version: %w", err)
	}
	if payload.APIVersion == "" {
		return "", errors.New("docker /version returned empty ApiVersion")
	}

	c.mu.Lock()
	c.apiVersion = payload.APIVersion
	c.mu.Unlock()

	return payload.APIVersion, nil
}

// ListContainers returns running Docker and Pterodactyl Wings containers.
func (c *DockerClient) ListContainers(ctx context.Context) ([]ContainerInfo, error) {
	prefix, err := c.apiPrefix(ctx)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+prefix+"/containers/json", http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build docker containers request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list docker containers: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker containers/json returned status %d", resp.StatusCode)
	}

	var raw []dockerContainerJSON
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDockerJSONBytes)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode docker containers: %w", err)
	}

	out := make([]ContainerInfo, 0, len(raw))
	for _, rc := range raw {
		out = append(out, convertDockerContainer(rc))
	}

	return out, nil
}

// WatchEvents streams container start/stop/die events from GET /v<api>/events until ctx ends.
func (c *DockerClient) WatchEvents(ctx context.Context, out chan<- ContainerEvent) error {
	prefix, err := c.apiPrefix(ctx)
	if err != nil {
		return err
	}

	filters := url.QueryEscape(`{"type":["container"],"event":["start","stop","die"]}`)
	endpoint := c.baseURL + prefix + "/events?filters=" + filters
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return fmt.Errorf("build docker events request: %w", err)
	}

	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("open docker events stream: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker /events returned status %d", resp.StatusCode)
	}

	return readDockerEvents(ctx, resp.Body, out)
}

// Close releases idle HTTP connections held by the client.
func (c *DockerClient) Close() error {
	c.httpClient.CloseIdleConnections()
	c.streamHTTP.CloseIdleConnections()
	return nil
}

func (c *DockerClient) apiPrefix(ctx context.Context) (string, error) {
	c.mu.RLock()
	ver := c.apiVersion
	c.mu.RUnlock()

	if ver == "" {
		var err error
		ver, err = c.NegotiateVersion(ctx)
		if err != nil {
			return "", err
		}
	}

	return "/v" + ver, nil
}
