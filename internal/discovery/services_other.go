//go:build !linux

package discovery

import (
	"context"

	"github.com/hybridmind1337/adarga/internal/discovery/probe"
)

func detectServices(_ context.Context, _ string, _ *probe.Registry, _ map[string]probe.Result) []ServiceInfo {
	return nil
}
