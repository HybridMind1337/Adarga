//go:build linux

package discovery

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/shirou/gopsutil/v4/host"
	"golang.org/x/sys/unix"
)

func detectSystem(ctx context.Context) SystemInfo {
	info := SystemInfo{}

	if h, err := os.Hostname(); err == nil {
		info.Hostname = h
	}
	if hostInfo, err := host.InfoWithContext(ctx); err == nil {
		if info.Hostname == "" {
			info.Hostname = hostInfo.Hostname
		}
		if hostInfo.Platform != "" {
			info.Distro = hostInfo.Platform
			info.DistroVersion = hostInfo.PlatformVersion
		}
		if hostInfo.KernelVersion != "" {
			info.KernelRelease = hostInfo.KernelVersion
		}
	}

	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		distro, ver := ParseOSRelease(string(raw))
		if distro != "" {
			info.Distro = distro
		}
		if ver != "" {
			info.DistroVersion = ver
		}
	}

	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.KernelRelease = strings.TrimSpace(string(raw))
	}
	if maj, minVer, ok := ParseKernelVersion(info.KernelRelease); ok {
		info.KernelMajor = maj
		info.KernelMinor = minVer
	}

	info.Virtualization = detectLinuxVirtualization()
	info.BPFAvailable = probeLinuxBPF(info.Virtualization, info.KernelMajor, info.KernelMinor)
	info.XDP = EvaluateXDPCandidate(info.KernelMajor, info.KernelMinor, info.Virtualization, info.BPFAvailable)
	info.EgressHook = SelectEgressHook(info.KernelMajor, info.KernelMinor, info.BPFAvailable)

	return info
}

func detectLinuxVirtualization() Virtualization {
	sig := VirtSignals{
		HasProcVZ:     pathExists("/proc/vz"),
		HasProcBC:     pathExists("/proc/bc"),
		HasDockerEnv:  pathExists("/.dockerenv"),
		InitEnviron:   readTrimmedFile("/proc/1/environ"),
		CgroupContent: readTrimmedFile("/proc/1/cgroup"),
		DMIProduct:    readTrimmedFile("/sys/class/dmi/id/product_name"),
		DMIVendor:     readTrimmedFile("/sys/class/dmi/id/sys_vendor"),
		Hypervisor:    readTrimmedFile("/sys/hypervisor/type"),
	}

	return DetectVirtualizationFromSignals(sig)
}

func probeLinuxBPF(virt Virtualization, major, minor int) bool {
	if virt == VirtOpenVZ || virt == VirtLXC {
		return false
	}
	if major < kernelBPFMinMajor || (major == kernelBPFMinMajor && minor < kernelBPFMinMinor) {
		return false
	}

	// Probe the bpf(2) syscall directly with an invalid command; ENOSYS means kernel
	// lacks CONFIG_BPF_SYSCALL, whereas EINVAL/EPERM confirms BPF syscall presence.
	_, _, errno := unix.Syscall(unix.SYS_BPF, uintptr(^uint(0)), 0, 0)
	return errno != unix.ENOSYS
}

func readNICDriver(iface string) string {
	link, err := os.Readlink(path.Join("/sys/class/net", iface, "device", "driver"))
	if err != nil {
		return ""
	}

	return filepath.Base(link)
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func readTrimmedFile(p string) string {
	raw, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return ""
	}

	return strings.TrimSpace(string(raw))
}
