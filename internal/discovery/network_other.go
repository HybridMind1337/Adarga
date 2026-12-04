//go:build !linux

package discovery

func detectNetwork() (info NetworkInfo, primaryDriver string) {
	return NetworkInfo{}, ""
}
