package whitelist

import "fmt"

// Source identifies why a prefix is whitelisted.
type Source uint8

const (
	SourceSystemLoopback Source = iota + 1
	SourceSystemHostIP
	SourceSystemGateway
	SourceSystemDNS
	SourceSystemAdmin
	SourceSystemLocalNet
	SourceOperator
)

// String returns the canonical source label.
func (s Source) String() string {
	switch s {
	case SourceSystemLoopback:
		return "system_loopback"
	case SourceSystemHostIP:
		return "system_host_ip"
	case SourceSystemGateway:
		return "system_gateway"
	case SourceSystemDNS:
		return "system_dns"
	case SourceSystemAdmin:
		return "system_admin"
	case SourceSystemLocalNet:
		return "system_local_net"
	case SourceOperator:
		return "operator"
	default:
		return fmt.Sprintf("source(%d)", uint8(s))
	}
}

// MarshalText serializes Source as text.
func (s Source) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText decodes Source from text.
func (s *Source) UnmarshalText(text []byte) error {
	switch string(text) {
	case "system_loopback":
		*s = SourceSystemLoopback
	case "system_host_ip":
		*s = SourceSystemHostIP
	case "system_gateway":
		*s = SourceSystemGateway
	case "system_dns":
		*s = SourceSystemDNS
	case "system_admin":
		*s = SourceSystemAdmin
	case "system_local_net":
		*s = SourceSystemLocalNet
	case "operator":
		*s = SourceOperator
	default:
		return fmt.Errorf("unknown whitelist source %q", string(text))
	}
	return nil
}
