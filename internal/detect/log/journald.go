package log

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"sync"

	"github.com/hybridmind1337/adarga/internal/defaults"
)

const (
	maxBufferedJournalLines = 512
	journalctlFixedFlags    = 4
)

type journaldRecord struct {
	Message string `json:"MESSAGE"`
}

// ParseJournaldJSONLine extracts the raw log MESSAGE string from one line of
// `journalctl --output=json` output (handling string or byte-array encodings).
func ParseJournaldJSONLine(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return "", false
	}
	var rec journaldRecord
	if err := json.Unmarshal([]byte(trimmed), &rec); err != nil || rec.Message == "" {
		return "", false
	}
	return rec.Message, true
}

// JournaldStream tails systemd journal units via `journalctl --output=json --follow`
// with zero CGO dependency (for Debian 12+, Fedora, and Arch hosts without auth.log).
type JournaldStream struct {
	units []string

	mu    sync.Mutex
	lines []string
}

// NewJournaldStream constructs a zero-CGO journalctl stream reader for units.
func NewJournaldStream(units ...string) *JournaldStream {
	if len(units) == 0 {
		units = []string{"ssh", "sshd"}
	}
	return &JournaldStream{units: units}
}

// Run spawns journalctl and buffers parsed MESSAGE lines until ctx is cancelled.
func (j *JournaldStream) Run(ctx context.Context) error {
	bin, err := exec.LookPath("journalctl")
	if err != nil {
		return fmt.Errorf("journalctl not available: %w", err)
	}

	args := make([]string, 0, len(j.units)+journalctlFixedFlags)
	for _, u := range j.units {
		args = append(args, "--unit="+u)
	}
	args = append(args, "--output=json", "--lines=0", "--follow", "--no-pager")

	cmd := exec.CommandContext(ctx, bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("journalctl stdout pipe: %w", err)
	}
	if startErr := cmd.Start(); startErr != nil {
		return fmt.Errorf("start journalctl: %w", startErr)
	}

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, defaults.LogMaxLineBytes), defaults.LogMaxLineBytes)
	for sc.Scan() {
		if msg, ok := ParseJournaldJSONLine(sc.Text()); ok {
			j.appendLine(msg)
		}
	}

	waitErr := cmd.Wait()
	select {
	case <-ctx.Done():
		return nil
	default:
	}
	if scanErr := sc.Err(); scanErr != nil {
		return scanErr
	}
	return waitErr
}

// Drain returns and clears all buffered journal lines since the previous call.
func (j *JournaldStream) Drain() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.lines) == 0 {
		return nil
	}
	out := j.lines
	j.lines = nil
	return out
}

func (j *JournaldStream) appendLine(line string) {
	j.mu.Lock()
	if len(j.lines) < maxBufferedJournalLines {
		j.lines = append(j.lines, line)
	}
	j.mu.Unlock()
}
