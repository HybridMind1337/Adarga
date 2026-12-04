package discovery

import (
	"strconv"
	"strings"
)

const (
	kernelTCXMinMajor   = 6
	kernelTCXMinMinor   = 6
	kernelBPFMinMajor   = 5
	kernelBPFMinMinor   = 4
	kernelXDPMinMajor   = 5
	kernelXDPMinMinor   = 8
	kernelVersionFields = 2
)

// ParseOSRelease extracts distro ID/NAME and VERSION_ID from /etc/os-release content.
func ParseOSRelease(content string) (distro, version string) {
	for line := range strings.SplitSeq(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			distro = v
		case "VERSION_ID":
			version = v
		case "PRETTY_NAME":
			if distro == "" {
				distro = v
			}
		}
	}

	return distro, version
}

// ParseKernelVersion extracts (major, minor) from a Linux kernel release string
// such as "6.8.0-45-generic" or "5.15.146-1-pve".
func ParseKernelVersion(release string) (major, minor int, ok bool) {
	base, _, _ := strings.Cut(strings.TrimSpace(release), "-")
	parts := strings.Split(base, ".")
	if len(parts) < kernelVersionFields {
		return 0, 0, false
	}

	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return 0, 0, false
	}
	minVer, err := strconv.Atoi(parts[1])
	if err != nil || minVer < 0 {
		return 0, 0, false
	}

	return maj, minVer, true
}

// VirtSignals captures raw host artifacts used to classify virtualization without guessing.
type VirtSignals struct {
	HasProcVZ     bool
	HasProcBC     bool
	HasDockerEnv  bool
	InitEnviron   string
	CgroupContent string
	DMIProduct    string
	DMIVendor     string
	Hypervisor    string
}

// DetectVirtualizationFromSignals classifies host virtualization from real kernel/DMI signals.
func DetectVirtualizationFromSignals(sig VirtSignals) Virtualization {
	if sig.HasProcVZ && !sig.HasProcBC {
		return VirtOpenVZ
	}

	envLower := strings.ToLower(sig.InitEnviron)
	cgroupLower := strings.ToLower(sig.CgroupContent)
	if strings.Contains(envLower, "container=lxc") || strings.Contains(cgroupLower, "lxc") {
		return VirtLXC
	}
	if sig.HasDockerEnv || strings.Contains(cgroupLower, "docker") {
		return VirtDocker
	}

	combined := strings.ToLower(sig.DMIProduct + " " + sig.DMIVendor + " " + sig.Hypervisor)
	switch {
	case strings.Contains(combined, "kvm"), strings.Contains(combined, "qemu"), strings.Contains(combined, "bochs"), strings.Contains(combined, "proxmox"):
		return VirtKVM
	case strings.Contains(combined, "xen"):
		return VirtXen
	case strings.TrimSpace(combined) != "":
		return VirtBareMetal
	default:
		return VirtUnknown
	}
}

// SelectEgressHook determines the supported TC egress eBPF attachment mechanism:
// TCX on Linux kernels >= 6.6, clsact qdisc + BPF filter on >= 5.4, or none.
func SelectEgressHook(major, minor int, bpfAvailable bool) EgressHook {
	if !bpfAvailable {
		return EgressNone
	}
	if major > kernelTCXMinMajor || (major == kernelTCXMinMajor && minor >= kernelTCXMinMinor) {
		return EgressTCX
	}
	if major > kernelBPFMinMajor || (major == kernelBPFMinMajor && minor >= kernelBPFMinMinor) {
		return EgressTCClsact
	}

	return EgressNone
}

// EvaluateXDPCandidate reports whether the kernel and virtualization layer can
// attempt XDP attachment. Final mode selection (native -> generic -> AF_PACKET)
// happens once during real attachment in capture, never via driver name guessing
// or inside the periodic discovery loop.
func EvaluateXDPCandidate(major, minor int, virt Virtualization, bpfAvailable bool) XDPMode {
	if !bpfAvailable || virt == VirtOpenVZ || virt == VirtLXC {
		return XDPNone
	}
	if major < kernelXDPMinMajor || (major == kernelXDPMinMajor && minor < kernelXDPMinMinor) {
		return XDPNone
	}

	return XDPCandidate
}
