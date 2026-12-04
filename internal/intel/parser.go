package intel

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

const maxFeedLineBytes = 1024 * 1024

type spamhausEntry struct {
	CIDR string `json:"cidr"`
	Type string `json:"type"`
}

// ParseSpamhausJSON parses Spamhaus NDJSON drop_v4.json / drop_v6.json feeds,
// skipping metadata footer objects and malformed lines.
func ParseSpamhausJSON(r io.Reader) ([]netip.Prefix, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, maxFeedLineBytes), maxFeedLineBytes)

	var prefixes []netip.Prefix
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var ent spamhausEntry
		if err := json.Unmarshal([]byte(line), &ent); err != nil {
			continue
		}
		if ent.Type == "metadata" || ent.CIDR == "" {
			continue
		}
		p, err := netx.ParsePrefixOrAddr(ent.CIDR)
		if err != nil {
			continue
		}
		prefixes = append(prefixes, p)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan spamhaus json: %w", err)
	}
	return prefixes, nil
}

// ParseNetset parses FireHOL .netset or plain IP/CIDR lists (ignoring '#' comments).
func ParseNetset(r io.Reader) ([]netip.Prefix, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, maxFeedLineBytes), maxFeedLineBytes)

	var prefixes []netip.Prefix
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Strip inline comments if present.
		if cut, _, ok := strings.Cut(line, "#"); ok {
			line = strings.TrimSpace(cut)
		}
		if line == "" {
			continue
		}
		p, err := netx.ParsePrefixOrAddr(line)
		if err != nil {
			continue
		}
		prefixes = append(prefixes, p)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan netset: %w", err)
	}
	return prefixes, nil
}

// ParseTorExitList parses Tor Project's torbulkexitlist (one exit IP per line).
func ParseTorExitList(r io.Reader) ([]netip.Prefix, error) {
	return ParseNetset(r)
}
