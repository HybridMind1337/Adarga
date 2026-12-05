//go:build !linux

package cli

import (
	"context"
	"fmt"
	"io"
)

func platformDoctorChecks() []doctorCheck {
	return []doctorCheck{{
		Name:   "platform",
		Status: "WARN",
		Detail: "Linux sysctl/conntrack diagnostics run on Linux hosts only",
	}}
}

func applyRecommendedSysctl(_ context.Context, out io.Writer) error {
	_, err := fmt.Fprintln(out, "[WARN] sysctl/apply               --apply-sysctl is supported on Linux hosts only")
	return err
}
