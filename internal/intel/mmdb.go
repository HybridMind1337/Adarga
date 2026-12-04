package intel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

const (
	mmdbDataSeparatorLen = 16
	mmdbRecordSize24     = 24
	mmdbRecordSize28     = 28
	mmdbRecordSize32     = 32
	mmdbBitsPerByte      = 8
	mmdbIPv4Version      = 4
	mmdbIPv4Bits         = 32
	mmdbIPv6Bits         = 128
	mmdbIPv4In6Offset    = 12
	mmdbMaxDepth         = 16

	mmdbShift8           = 8
	mmdbShift16          = 16
	mmdbShift24          = 24
	mmdbNibbleShift      = 4
	mmdbNibbleMask       = 0x0f
	mmdbCtrlTypeShift    = 5
	mmdbCtrlSizeMask     = 0x1f
	mmdbExtendedTypeBase = 7
	mmdbPtrSizeShift     = 3
	mmdbPtrSizeMask      = 0x03
	mmdbPtrVal3Mask      = 0x07
	mmdbPtrOff1          = 2048
	mmdbPtrOff2          = 526336
	mmdbSizeOff2         = 285
	mmdbSizeOff3         = 65821
	mmdbBytes3           = 3
	mmdbBytes4           = 4
	mmdbBytes8           = 8

	mmdbTypeExtended  = 0
	mmdbTypePointer   = 1
	mmdbTypeString    = 2
	mmdbTypeDouble    = 3
	mmdbTypeBytes     = 4
	mmdbTypeUint16    = 5
	mmdbTypeUint32    = 6
	mmdbTypeMap       = 7
	mmdbTypeInt32     = 8
	mmdbTypeUint64    = 9
	mmdbTypeUint128   = 10
	mmdbTypeSlice     = 11
	mmdbTypeBool      = 14
	mmdbTypeFloat     = 15
	mmdbSizeExtended1 = 29
	mmdbSizeExtended2 = 30
	mmdbSizeExtended3 = 31
)

var (
	mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")
	// ErrInvalidMMDB is returned when a .mmdb file is malformed or unsupported.
	ErrInvalidMMDB = errors.New("intel: invalid MaxMind DB file")
)

// MMDBReader is a lightweight, zero-dependency MaxMind DB v2 reader supporting
// official GeoLite2-ASN.mmdb and GeoLite2-Country.mmdb databases.
type MMDBReader struct {
	data       []byte
	nodeCount  uint32
	recordSize uint32
	ipVersion  uint32
	nodeBytes  uint32
	treeSize   uint32
	dataStart  uint32
}

// OpenMMDB loads a MaxMind DB v2 file from path into memory for O(log N) lookups.
func OpenMMDB(path string) (*MMDBReader, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read mmdb %q: %w", path, err)
	}
	return ParseMMDB(raw)
}

// ParseMMDB parses raw MaxMind DB v2 bytes.
func ParseMMDB(raw []byte) (*MMDBReader, error) {
	idx := bytes.LastIndex(raw, mmdbMetadataMarker)
	if idx < 0 {
		return nil, fmt.Errorf("%w: metadata marker missing", ErrInvalidMMDB)
	}
	metaStart := idx + len(mmdbMetadataMarker)
	val, _, err := decodeMMDBValue(raw[metaStart:], 0, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: decode metadata: %w", ErrInvalidMMDB, err)
	}
	meta, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: metadata root is not a map", ErrInvalidMMDB)
	}
	nodeCount := toUint32(meta["node_count"])
	recordSize := toUint32(meta["record_size"])
	ipVersion := toUint32(meta["ip_version"])
	if nodeCount == 0 || (recordSize != mmdbRecordSize24 && recordSize != mmdbRecordSize28 && recordSize != mmdbRecordSize32) {
		return nil, fmt.Errorf("%w: unsupported node_count=%d record_size=%d", ErrInvalidMMDB, nodeCount, recordSize)
	}
	nodeBytes := (recordSize * 2) / mmdbBitsPerByte
	treeSize := nodeCount * nodeBytes
	if int(treeSize)+mmdbDataSeparatorLen > len(raw) {
		return nil, fmt.Errorf("%w: truncated search tree", ErrInvalidMMDB)
	}
	return &MMDBReader{
		data:       raw,
		nodeCount:  nodeCount,
		recordSize: recordSize,
		ipVersion:  ipVersion,
		nodeBytes:  nodeBytes,
		treeSize:   treeSize,
		dataStart:  treeSize + mmdbDataSeparatorLen,
	}, nil
}

// LookupASN resolves autonomous system number and organization from a GeoLite2-ASN database.
func (r *MMDBReader) LookupASN(ip netip.Addr) (asn uint32, org string, ok bool) {
	rec, found := r.lookupMap(ip)
	if !found {
		return 0, "", false
	}
	asn = toUint32(rec["autonomous_system_number"])
	if s, isStr := rec["autonomous_system_organization"].(string); isStr {
		org = s
	}
	return asn, org, asn > 0 || org != ""
}

// LookupCountry resolves the ISO-3166 country code (e.g. "BG", "DE") from a GeoLite2-Country database.
func (r *MMDBReader) LookupCountry(ip netip.Addr) (string, bool) {
	rec, found := r.lookupMap(ip)
	if !found {
		return "", false
	}
	if countryMap, ok := rec["country"].(map[string]any); ok {
		if iso, isStr := countryMap["iso_code"].(string); isStr && iso != "" {
			return iso, true
		}
	}
	if iso, isStr := rec["iso_code"].(string); isStr && iso != "" {
		return iso, true
	}
	return "", false
}

func (r *MMDBReader) lookupMap(ip netip.Addr) (map[string]any, bool) {
	if r == nil {
		return nil, false
	}
	ip = netx.NormalizeAddr(ip)
	if !ip.IsValid() || (ip.Is6() && r.ipVersion == mmdbIPv4Version) {
		return nil, false
	}

	addrBytes, bitCount := r.addressBits(ip)
	var node uint32
	for i := range bitCount {
		if node >= r.nodeCount {
			break
		}
		bit := (addrBytes[i/mmdbBitsPerByte] >> (mmdbBitsPerByte - 1 - (i % mmdbBitsPerByte))) & 1
		node = r.readNodeRecord(node, bit)
	}
	if node <= r.nodeCount {
		return nil, false
	}
	dataOffset := node - r.nodeCount - mmdbDataSeparatorLen
	if int(r.dataStart)+int(dataOffset) >= len(r.data) {
		return nil, false
	}
	val, _, err := decodeMMDBValue(r.data[r.dataStart:], int(dataOffset), 0)
	if err != nil {
		return nil, false
	}
	m, ok := val.(map[string]any)
	return m, ok
}

func (r *MMDBReader) addressBits(ip netip.Addr) (addrBytes []byte, bitCount int) {
	if r.ipVersion == mmdbIPv4Version {
		b4 := ip.As4()
		return b4[:], mmdbIPv4Bits
	}
	b16 := ip.As16()
	if ip.Is4() {
		// MaxMind IPv6 trees store IPv4 addresses under ::/96 (96 leading zero bits).
		var v4In6 [mmdbDataSeparatorLen]byte
		b4 := ip.As4()
		copy(v4In6[mmdbIPv4In6Offset:], b4[:])
		b16 = v4In6
	}
	return b16[:], mmdbIPv6Bits
}

func (r *MMDBReader) readNodeRecord(node uint32, bit byte) uint32 {
	off := int(node * r.nodeBytes)
	switch r.recordSize {
	case mmdbRecordSize24:
		if bit == 0 {
			return uint32(r.data[off])<<mmdbShift16 | uint32(r.data[off+1])<<mmdbShift8 | uint32(r.data[off+2])
		}
		return uint32(r.data[off+mmdbBytes3])<<mmdbShift16 | uint32(r.data[off+mmdbBytes4])<<mmdbShift8 | uint32(r.data[off+mmdbBytes4+1])
	case mmdbRecordSize28:
		mid := r.data[off+mmdbBytes3]
		if bit == 0 {
			return uint32(mid>>mmdbNibbleShift)<<mmdbShift24 | uint32(r.data[off])<<mmdbShift16 | uint32(r.data[off+1])<<mmdbShift8 | uint32(r.data[off+2])
		}
		return uint32(mid&mmdbNibbleMask)<<mmdbShift24 | uint32(r.data[off+mmdbBytes4])<<mmdbShift16 | uint32(r.data[off+mmdbBytes4+1])<<mmdbShift8 | uint32(r.data[off+mmdbBytes4+2])
	default:
		if bit == 0 {
			return binary.BigEndian.Uint32(r.data[off : off+mmdbBytes4])
		}
		return binary.BigEndian.Uint32(r.data[off+mmdbBytes4 : off+mmdbBytes8])
	}
}

func decodeMMDBValue(sec []byte, off, depth int) (val any, nextOff int, err error) {
	if depth > mmdbMaxDepth || off < 0 || off >= len(sec) {
		return nil, 0, ErrInvalidMMDB
	}
	ctrl := sec[off]
	off++
	typ := int(ctrl >> mmdbCtrlTypeShift)
	size := int(ctrl & mmdbCtrlSizeMask)

	if typ == mmdbTypePointer {
		ptr, next, pErr := decodeMMDBPointer(sec, off, size)
		if pErr != nil {
			return nil, 0, pErr
		}
		v, _, vErr := decodeMMDBValue(sec, ptr, depth+1)
		return v, next, vErr
	}
	if typ == mmdbTypeExtended {
		if off >= len(sec) {
			return nil, 0, ErrInvalidMMDB
		}
		typ = int(sec[off]) + mmdbExtendedTypeBase
		off++
	}
	size, off, err = decodeMMDBSize(sec, off, size)
	if err != nil {
		return nil, 0, err
	}
	return decodeMMDBPayload(sec, off, typ, size, depth)
}

func decodeMMDBPointer(sec []byte, off, sizeBits int) (ptr, nextOff int, err error) {
	pSize := (sizeBits >> mmdbPtrSizeShift) & mmdbPtrSizeMask
	val3 := sizeBits & mmdbPtrVal3Mask
	switch pSize {
	case 0:
		if off+1 > len(sec) {
			return 0, 0, ErrInvalidMMDB
		}
		return (val3 << mmdbShift8) | int(sec[off]), off + 1, nil
	case 1:
		if off+2 > len(sec) {
			return 0, 0, ErrInvalidMMDB
		}
		return ((val3 << mmdbShift16) | int(sec[off])<<mmdbShift8 | int(sec[off+1])) + mmdbPtrOff1, off + 2, nil
	case 2:
		if off+mmdbBytes3 > len(sec) {
			return 0, 0, ErrInvalidMMDB
		}
		return ((val3 << mmdbShift24) | int(sec[off])<<mmdbShift16 | int(sec[off+1])<<mmdbShift8 | int(sec[off+2])) + mmdbPtrOff2, off + mmdbBytes3, nil
	default:
		if off+mmdbBytes4 > len(sec) {
			return 0, 0, ErrInvalidMMDB
		}
		return int(binary.BigEndian.Uint32(sec[off : off+mmdbBytes4])), off + mmdbBytes4, nil
	}
}

func decodeMMDBSize(sec []byte, off, size int) (resolved, nextOff int, err error) {
	switch size {
	case mmdbSizeExtended1:
		if off+1 > len(sec) {
			return 0, 0, ErrInvalidMMDB
		}
		return mmdbSizeExtended1 + int(sec[off]), off + 1, nil
	case mmdbSizeExtended2:
		if off+2 > len(sec) {
			return 0, 0, ErrInvalidMMDB
		}
		return mmdbSizeOff2 + int(sec[off])<<mmdbShift8 + int(sec[off+1]), off + 2, nil
	case mmdbSizeExtended3:
		if off+mmdbBytes3 > len(sec) {
			return 0, 0, ErrInvalidMMDB
		}
		return mmdbSizeOff3 + int(sec[off])<<mmdbShift16 + int(sec[off+1])<<mmdbShift8 + int(sec[off+2]), off + mmdbBytes3, nil
	default:
		return size, off, nil
	}
}

func decodeMMDBPayload(sec []byte, off, typ, size, depth int) (val any, nextOff int, err error) {
	switch typ {
	case mmdbTypeMap:
		return decodeMMDBMap(sec, off, size, depth)
	case mmdbTypeSlice:
		return decodeMMDBSlice(sec, off, size, depth)
	default:
		return decodeMMDBScalar(sec, off, typ, size)
	}
}

func decodeMMDBScalar(sec []byte, off, typ, size int) (val any, nextOff int, err error) {
	switch typ {
	case mmdbTypeString:
		if off+size > len(sec) {
			return nil, 0, ErrInvalidMMDB
		}
		return string(sec[off : off+size]), off + size, nil
	case mmdbTypeBytes, mmdbTypeUint128:
		if off+size > len(sec) {
			return nil, 0, ErrInvalidMMDB
		}
		return append([]byte(nil), sec[off:off+size]...), off + size, nil
	case mmdbTypeUint16, mmdbTypeUint32, mmdbTypeUint64:
		return decodeMMDBUint(sec, off, size)
	case mmdbTypeInt32:
		u, next, uErr := decodeMMDBUint(sec, off, size)
		if uErr != nil || size > mmdbBytes4 {
			return nil, 0, ErrInvalidMMDB
		}
		return int32(u), next, nil //nolint:gosec // MaxMind int32 wire format.
	case mmdbTypeDouble:
		if off+mmdbBytes8 > len(sec) {
			return nil, 0, ErrInvalidMMDB
		}
		return math.Float64frombits(binary.BigEndian.Uint64(sec[off : off+mmdbBytes8])), off + mmdbBytes8, nil
	case mmdbTypeFloat:
		if off+mmdbBytes4 > len(sec) {
			return nil, 0, ErrInvalidMMDB
		}
		return math.Float32frombits(binary.BigEndian.Uint32(sec[off : off+mmdbBytes4])), off + mmdbBytes4, nil
	case mmdbTypeBool:
		return size != 0, off, nil
	default:
		return nil, 0, fmt.Errorf("%w: unsupported type %d", ErrInvalidMMDB, typ)
	}
}

func decodeMMDBUint(sec []byte, off, size int) (val uint64, nextOff int, err error) {
	if off+size > len(sec) || size > mmdbBytes8 {
		return 0, 0, ErrInvalidMMDB
	}
	var u uint64
	for i := range size {
		u = (u << mmdbBitsPerByte) | uint64(sec[off+i])
	}
	return u, off + size, nil
}

func decodeMMDBMap(sec []byte, off, size, depth int) (out map[string]any, nextOff int, err error) {
	m := make(map[string]any, size)
	cur := off
	for range size {
		k, kNext, kErr := decodeMMDBValue(sec, cur, depth+1)
		if kErr != nil {
			return nil, 0, kErr
		}
		v, vNext, vErr := decodeMMDBValue(sec, kNext, depth+1)
		if vErr != nil {
			return nil, 0, vErr
		}
		if ks, ok := k.(string); ok {
			m[ks] = v
		}
		cur = vNext
	}
	return m, cur, nil
}

func decodeMMDBSlice(sec []byte, off, size, depth int) (out []any, nextOff int, err error) {
	arr := make([]any, 0, size)
	cur := off
	for range size {
		v, vNext, vErr := decodeMMDBValue(sec, cur, depth+1)
		if vErr != nil {
			return nil, 0, vErr
		}
		arr = append(arr, v)
		cur = vNext
	}
	return arr, cur, nil
}

func toUint32(v any) uint32 {
	if u, ok := v.(uint64); ok && u <= math.MaxUint32 {
		return uint32(u)
	}
	return 0
}
