//go:build !linux

package cli

func platformDoctorChecks() []doctorCheck {
	return []doctorCheck{{
		Name:   "platform",
		Status: "WARN",
		Detail: "Linux sysctl/conntrack diagnostics run on Linux hosts only",
	}}
}
