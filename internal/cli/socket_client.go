// Package cli implements Adarga's Cobra command-line interface. Mutating
// commands communicate exclusively over the privileged Unix domain socket
// (/run/adarga/adarga.sock) so CLI processes never contend for the bbolt lock
// while the daemon is running.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

const (
	controlBaseURL     = "http://adarga"
	maxControlRespSize = 4 << 20
)

// ErrDaemonUnavailable is returned when the privileged control socket cannot be reached.
var ErrDaemonUnavailable = errors.New("adarga daemon is not reachable on control socket")

// SocketClient talks to the Adarga daemon over its root-owned Unix socket.
type SocketClient struct {
	socketPath string
	baseURL    string
	httpClient *http.Client
}

// NewSocketClient constructs a control client connected to socketPath
// (defaults to defaults.ControlSocketPath when empty).
func NewSocketClient(socketPath string) *SocketClient {
	if socketPath == "" {
		socketPath = defaults.ControlSocketPath
	}

	dialer := &net.Dialer{Timeout: defaults.HTTPClientTimeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}

	return &SocketClient{
		socketPath: socketPath,
		baseURL:    controlBaseURL,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   defaults.HTTPClientTimeout,
		},
	}
}

// NewSocketClientWithHTTP builds a SocketClient over an arbitrary baseURL and
// http.Client for deterministic unit tests.
func NewSocketClientWithHTTP(baseURL string, client *http.Client) *SocketClient {
	return &SocketClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: client,
	}
}

func (c *SocketClient) doJSON(ctx context.Context, method, path string, reqBody, respBody any) error {
	var bodyReader io.Reader = http.NoBody
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build request %s %s: %w", method, path, err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w (%s): %w", ErrDaemonUnavailable, c.socketPath, err)
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxControlRespSize))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= http.StatusBadRequest {
		return fmt.Errorf("daemon rejected %s %s (%d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}

	if respBody != nil && len(data) > 0 {
		if err := json.Unmarshal(data, respBody); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

type prefixDeleteRequest struct {
	Prefix string `json:"prefix"`
}

func newPrefixDeleteCmd(use, short, endpoint, successFmt string, getClient func() *SocketClient, out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pfx, err := netx.ParsePrefixOrAddr(args[0])
			if err != nil {
				return err
			}
			req := prefixDeleteRequest{Prefix: pfx.String()}
			if doErr := getClient().doJSON(cmd.Context(), http.MethodDelete, endpoint, req, nil); doErr != nil {
				return doErr
			}
			_, err = fmt.Fprintf(out, successFmt, pfx)
			return err
		},
	}
}
