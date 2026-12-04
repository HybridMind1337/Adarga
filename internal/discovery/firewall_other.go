//go:build !linux

package discovery

import "context"

func detectFirewall(_ context.Context) FirewallInfo {
	return EvaluateFirewallCapabilities(false, false, false, false)
}
