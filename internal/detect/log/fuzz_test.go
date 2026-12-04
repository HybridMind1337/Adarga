package log_test

import (
	"testing"
	"time"

	detlog "github.com/hybridmind1337/adarga/internal/detect/log"
)

func FuzzLogDetectors(f *testing.F) {
	f.Add(`Dec  4 12:00:01 vps sshd[1234]: Failed password for invalid user admin from 198.51.100.77 port 54321 ssh2`)
	f.Add(`104.16.1.5 - - [04/Dec/2026:12:00:00 +0000] "POST /wp-login.php HTTP/1.1" 401 123 "-" "BadBot/1.0" "198.51.100.99"`)
	f.Add(`invalid malformed line`)

	sshDet := detlog.NewSSHDetector(22)
	webDet := detlog.NewWebDetector(443, detlog.NewTrustedCDN())
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	f.Fuzz(func(_ *testing.T, line string) {
		_ = sshDet.IngestLines([]string{line}, now)
		_ = webDet.IngestLines([]string{line}, now)
	})
}
