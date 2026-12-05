//go:build linux

package capture

import (
	"os"
	"path/filepath"
	"strings"
)

// IsVirtNICDriver reports whether iface uses a paravirtualized NIC driver
// (such as KVM virtio_net, Hyper-V hv_netvsc, VMware vmxnet3, or Xen netfront)
// where attaching native XDP triggers a brief RX queue reset that can cause
// momentary packet loss / SZ_GetSpace overflows on live game servers.
func IsVirtNICDriver(iface string) (driver string, isVirt bool) {
	if iface == "" {
		return "", false
	}
	linkPath := "/sys/class/net/" + filepath.Base(iface) + "/device/driver"
	target, err := os.Readlink(linkPath)
	if err != nil {
		return "", false
	}
	drv := filepath.Base(target)
	switch strings.ToLower(drv) {
	case "virtio_net", "hv_netvsc", "vmxnet3", "xen-netfront", "xen_netfront":
		return drv, true
	default:
		return drv, false
	}
}
