//go:build linux

package discovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const probeIPSetTimeoutSec uint32 = 5

func detectFirewall(ctx context.Context) FirewallInfo {
	krel := readTrimmedFile("/proc/sys/kernel/osrelease")

	nftOK := hasBinary("nft") && (pathExists("/sys/module/nf_tables") || hasModuleInKernelDep(krel, "nf_tables"))
	iptablesOK := hasBinary("iptables")
	ipsetOK := probeIPSetAvailability(krel)
	dockerChains := detectDockerChains(ctx, nftOK, iptablesOK)

	return EvaluateFirewallCapabilities(nftOK, iptablesOK, ipsetOK, dockerChains)
}

// probeIPSetAvailability verifies ip_set via a real netlink temporary-set create
// and immediate destroy. When running without CAP_NET_ADMIN (EPERM/EACCES), it
// falls back to inspecting /lib/modules/<krel>/modules.{dep,builtin}.
func probeIPSetAvailability(kernelRelease string) bool {
	setName := fmt.Sprintf("adarga_probe_%d", os.Getpid())
	timeout := probeIPSetTimeoutSec
	err := netlink.IpsetCreate(setName, "hash:ip", netlink.IpsetCreateOptions{
		Timeout: &timeout,
		Replace: true,
	})
	if err == nil {
		if destroyErr := netlink.IpsetDestroy(setName); destroyErr != nil {
			return true
		}
		return true
	}

	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return pathExists("/sys/module/ip_set") || hasModuleInKernelDep(kernelRelease, "ip_set")
	}

	return hasModuleInKernelDep(kernelRelease, "ip_set")
}

func hasModuleInKernelDep(kernelRelease, moduleName string) bool {
	if kernelRelease == "" {
		return false
	}

	for _, file := range []string{"modules.dep", "modules.builtin"} {
		content := readTrimmedFile(path.Join("/lib/modules", kernelRelease, file))
		if content != "" && HasModuleInDep(content, moduleName) {
			return true
		}
	}

	return false
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func detectDockerChains(ctx context.Context, nftOK, iptablesOK bool) bool {
	if iptablesOK {
		out, err := exec.CommandContext(ctx, "iptables", "-S").Output()
		if err == nil {
			text := string(out)
			if strings.Contains(text, "DOCKER-USER") || strings.Contains(text, "DOCKER") {
				return true
			}
		}
	}
	if nftOK {
		out, err := exec.CommandContext(ctx, "nft", "list", "tables").Output()
		if err == nil && strings.Contains(strings.ToLower(string(out)), "docker") {
			return true
		}
	}

	return false
}
