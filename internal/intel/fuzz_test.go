package intel_test

import (
	"bytes"
	"testing"

	"github.com/hybridmind1337/adarga/internal/intel"
)

func FuzzIntelFeedParsers(f *testing.F) {
	f.Add([]byte("{\"cidr\":\"198.51.100.0/24\",\"sblid\":\"SBL1\"}\n{\"type\":\"metadata\"}\n"))
	f.Add([]byte("# FireHOL\n10.0.0.0/8\n192.0.2.1 # inline comment\n"))
	f.Add([]byte("<html>502 Bad Gateway</html>"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if pfxs, err := intel.ParseSpamhausJSON(bytes.NewReader(raw)); err == nil {
			for _, p := range pfxs {
				if !p.IsValid() {
					t.Fatalf("ParseSpamhausJSON returned invalid prefix: %v", p)
				}
			}
		}
		if pfxs, err := intel.ParseNetset(bytes.NewReader(raw)); err == nil {
			for _, p := range pfxs {
				if !p.IsValid() {
					t.Fatalf("ParseNetset returned invalid prefix: %v", p)
				}
			}
		}
		if pfxs, err := intel.ParseTorExitList(bytes.NewReader(raw)); err == nil {
			for _, p := range pfxs {
				if !p.IsValid() {
					t.Fatalf("ParseTorExitList returned invalid prefix: %v", p)
				}
			}
		}
	})
}
