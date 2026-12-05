//go:build !linux

package capture

// IsVirtNICDriver always returns false on non-Linux hosts.
func IsVirtNICDriver(_ string) (driver string, isVirt bool) {
	return "", false
}
