//go:build !linux

package capture

import "context"

// Open returns ErrUnsupportedPlatform on non-Linux operating systems.
func Open(_ context.Context, _ Options) (Source, error) {
	return nil, ErrUnsupportedPlatform
}
