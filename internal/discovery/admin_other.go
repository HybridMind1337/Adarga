//go:build !linux

package discovery

import "context"

func detectOSActiveAdminSessions(_ context.Context) []AdminSession {
	return nil
}
