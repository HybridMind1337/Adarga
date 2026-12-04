package intel_test

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/hybridmind1337/adarga/internal/intel"
)

func buildSyntheticMMDB(t *testing.T, record map[string]any) []byte {
	t.Helper()
	// Build a minimal valid MaxMind DB v2 with 1 node (record_size=24, ip_version=4)
	// pointing every IPv4 lookup to data offset 0.
	const (
		nodeCount  = 1
		recordSize = 24
		sepLen     = 16
	)
	dataRef := uint32(nodeCount + sepLen) // data offset 0
	var tree [6]byte
	// Left and right child both point to dataRef.
	tree[0], tree[1], tree[2] = byte(dataRef>>16), byte(dataRef>>8), byte(dataRef)
	tree[3], tree[4], tree[5] = byte(dataRef>>16), byte(dataRef>>8), byte(dataRef)

	dataBytes := encodeMMDBMap(record)
	metaBytes := encodeMMDBMap(map[string]any{
		"node_count":  uint32(nodeCount),
		"record_size": uint32(recordSize),
		"ip_version":  uint32(4),
	})
	marker := []byte("\xab\xcd\xefMaxMind.com")
	buf := make([]byte, 0, len(tree)+sepLen+len(dataBytes)+len(marker)+len(metaBytes))
	buf = append(buf, tree[:]...)
	buf = append(buf, make([]byte, sepLen)...)
	buf = append(buf, dataBytes...)
	buf = append(buf, marker...)
	buf = append(buf, metaBytes...)
	return buf
}

func encodeMMDBMap(m map[string]any) []byte {
	out := []byte{byte((7 << 5) | len(m))}
	for k, v := range m {
		out = append(out, encodeMMDBString(k)...)
		switch tv := v.(type) {
		case string:
			out = append(out, encodeMMDBString(tv)...)
		case uint32:
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], tv)
			out = append(out, byte((6<<5)|4))
			out = append(out, b[:]...)
		case map[string]any:
			out = append(out, encodeMMDBMap(tv)...)
		}
	}
	return out
}

func encodeMMDBString(s string) []byte {
	if len(s) >= 29 {
		out := make([]byte, 0, 2+len(s))
		out = append(out, byte((2<<5)|29), byte(len(s)-29))
		return append(out, []byte(s)...)
	}
	out := make([]byte, 0, 1+len(s))
	out = append(out, byte((2<<5)|len(s)))
	return append(out, []byte(s)...)
}

func TestMMDBReaderParsesASNAndCountry(t *testing.T) {
	t.Parallel()

	asnRaw := buildSyntheticMMDB(t, map[string]any{
		"autonomous_system_number":       uint32(24940),
		"autonomous_system_organization": "Hetzner Online GmbH",
	})
	asnDB, err := intel.ParseMMDB(asnRaw)
	if err != nil {
		t.Fatalf("ParseMMDB ASN failed: %v", err)
	}
	asn, org, ok := asnDB.LookupASN(netip.MustParseAddr("198.51.100.42"))
	if !ok || asn != 24940 || org != "Hetzner Online GmbH" {
		t.Fatalf("LookupASN = (%d, %q, %v), want (24940, Hetzner Online GmbH, true)", asn, org, ok)
	}

	countryRaw := buildSyntheticMMDB(t, map[string]any{
		"country": map[string]any{"iso_code": "BG"},
	})
	countryDB, err := intel.ParseMMDB(countryRaw)
	if err != nil {
		t.Fatalf("ParseMMDB Country failed: %v", err)
	}
	iso, ok := countryDB.LookupCountry(netip.MustParseAddr("198.51.100.42"))
	if !ok || iso != "BG" {
		t.Fatalf("LookupCountry = (%q, %v), want (BG, true)", iso, ok)
	}
}
