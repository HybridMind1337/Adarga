package discovery

import "fmt"

// Virtualization identifies the detected host virtualization layer.
type Virtualization uint8

const (
	VirtUnknown Virtualization = iota
	VirtBareMetal
	VirtKVM
	VirtOpenVZ
	VirtLXC
	VirtXen
	VirtDocker
)

// String returns the canonical virtualization label.
func (v Virtualization) String() string {
	switch v {
	case VirtBareMetal:
		return "bare-metal"
	case VirtKVM:
		return "kvm"
	case VirtOpenVZ:
		return "openvz"
	case VirtLXC:
		return "lxc"
	case VirtXen:
		return "xen"
	case VirtDocker:
		return "docker"
	default:
		return "unknown"
	}
}

// MarshalText serializes Virtualization as text.
func (v Virtualization) MarshalText() ([]byte, error) { return []byte(v.String()), nil }

// UnmarshalText decodes Virtualization from its canonical label.
func (v *Virtualization) UnmarshalText(text []byte) error {
	switch string(text) {
	case "bare-metal":
		*v = VirtBareMetal
	case "kvm":
		*v = VirtKVM
	case "openvz":
		*v = VirtOpenVZ
	case "lxc":
		*v = VirtLXC
	case "xen":
		*v = VirtXen
	case "docker":
		*v = VirtDocker
	case "unknown", "":
		*v = VirtUnknown
	default:
		return fmt.Errorf("unknown virtualization %q", string(text))
	}
	return nil
}

// XDPMode describes XDP candidacy reported by discovery (final native vs generic
// vs AF_PACKET selection happens once during real attachment in capture).
type XDPMode uint8

const (
	XDPNone XDPMode = iota
	XDPCandidate
)

// String returns the canonical XDP candidacy label.
func (m XDPMode) String() string {
	switch m {
	case XDPCandidate:
		return "candidate"
	default:
		return "none"
	}
}

// MarshalText serializes XDPMode as text.
func (m XDPMode) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText decodes XDPMode from its canonical label.
func (m *XDPMode) UnmarshalText(text []byte) error {
	switch string(text) {
	case "candidate":
		*m = XDPCandidate
	case "none", "":
		*m = XDPNone
	default:
		return fmt.Errorf("unknown xdp mode %q", string(text))
	}
	return nil
}

// EgressHook identifies the detected kernel TC egress attachment mechanism.
type EgressHook uint8

const (
	EgressNone EgressHook = iota
	EgressTCClsact
	EgressTCX
)

// String returns the canonical egress hook name.
func (h EgressHook) String() string {
	switch h {
	case EgressTCX:
		return "tcx"
	case EgressTCClsact:
		return "tc-clsact"
	default:
		return "none"
	}
}

// MarshalText serializes EgressHook as text.
func (h EgressHook) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText decodes EgressHook from its canonical label.
func (h *EgressHook) UnmarshalText(text []byte) error {
	switch string(text) {
	case "tcx":
		*h = EgressTCX
	case "tc-clsact":
		*h = EgressTCClsact
	case "none", "":
		*h = EgressNone
	default:
		return fmt.Errorf("unknown egress hook %q", string(text))
	}
	return nil
}

// FirewallBackendKind identifies the detected packet-filtering backend.
type FirewallBackendKind uint8

const (
	FirewallNone FirewallBackendKind = iota
	FirewallNFTables
	FirewallIPTablesIPSet
)

// String returns the canonical firewall backend label.
func (k FirewallBackendKind) String() string {
	switch k {
	case FirewallNFTables:
		return "nftables"
	case FirewallIPTablesIPSet:
		return "iptables+ipset"
	default:
		return "none"
	}
}

// MarshalText serializes FirewallBackendKind as text.
func (k FirewallBackendKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText decodes FirewallBackendKind from its canonical label.
func (k *FirewallBackendKind) UnmarshalText(text []byte) error {
	switch string(text) {
	case "nftables":
		*k = FirewallNFTables
	case "iptables+ipset":
		*k = FirewallIPTablesIPSet
	case "none", "":
		*k = FirewallNone
	default:
		return fmt.Errorf("unknown firewall backend %q", string(text))
	}
	return nil
}

// LogFormat classifies a discovered log source for downstream parsers.
type LogFormat uint8

const (
	LogFormatUnknown LogFormat = iota
	LogFormatNginxAccess
	LogFormatNginxError
	LogFormatApacheAccess
	LogFormatApacheError
	LogFormatSSHAuth
	LogFormatJournald
)

// String returns the canonical log format name.
func (f LogFormat) String() string {
	switch f {
	case LogFormatNginxAccess:
		return "nginx_access"
	case LogFormatNginxError:
		return "nginx_error"
	case LogFormatApacheAccess:
		return "apache_access"
	case LogFormatApacheError:
		return "apache_error"
	case LogFormatSSHAuth:
		return "ssh_auth"
	case LogFormatJournald:
		return "journald"
	default:
		return "unknown"
	}
}

// MarshalText serializes LogFormat as text.
func (f LogFormat) MarshalText() ([]byte, error) { return []byte(f.String()), nil }

// UnmarshalText decodes LogFormat from its canonical label.
func (f *LogFormat) UnmarshalText(text []byte) error {
	switch string(text) {
	case "nginx_access":
		*f = LogFormatNginxAccess
	case "nginx_error":
		*f = LogFormatNginxError
	case "apache_access":
		*f = LogFormatApacheAccess
	case "apache_error":
		*f = LogFormatApacheError
	case "ssh_auth":
		*f = LogFormatSSHAuth
	case "journald":
		*f = LogFormatJournald
	case "unknown", "":
		*f = LogFormatUnknown
	default:
		return fmt.Errorf("unknown log format %q", string(text))
	}
	return nil
}
