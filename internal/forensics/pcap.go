// Package forensics implements bounded in-memory packet ring buffering,
// standard libpcap (.pcap) incident dumps with disk-space rotation, and
// bbolt-backed incident timeline persistence (TTD/TTM).
package forensics

import (
	"bufio"
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hybridmind1337/adarga/internal/capture"
	"github.com/hybridmind1337/adarga/internal/defaults"
	"github.com/hybridmind1337/adarga/internal/kit/ringbuf"
)

const (
	pcapMagicLittleEndian uint32 = 0xa1b2c3d4
	pcapVersionMajor      uint16 = 2
	pcapVersionMinor      uint16 = 4
	pcapDefaultSnapLen    uint32 = 65535
	pcapLinkTypeEthernet  uint32 = 1
	microsPerSecond              = 1_000_000
	nanosPerMicro                = 1_000
	pcapExt                      = ".pcap"
)

// Options configures the forensic PCAP ring buffer and disk rotation limits.
type Options struct {
	OutputDir       string
	RingCapacity    int
	MaxDiskBytes    int64
	CaptureDuration time.Duration
}

// Recorder buffers raw packets in a bounded ring and writes rotated libpcap dumps
// for the opening seconds of security incidents.
type Recorder struct {
	dir             string
	maxDiskBytes    int64
	captureDuration time.Duration
	ring            *ringbuf.Ring[capture.RawPacket]
	ioMu            sync.Mutex
}

// NewRecorder constructs a forensic Recorder with bounded RAM and disk ceilings.
func NewRecorder(opts Options) *Recorder {
	ringCap := opts.RingCapacity
	if ringCap <= 0 {
		ringCap = defaults.RawPacketRingCapacity
	}
	maxDisk := opts.MaxDiskBytes
	if maxDisk <= 0 {
		maxDisk = defaults.ForensicsMaxDiskBytes
	}
	dur := opts.CaptureDuration
	if dur <= 0 {
		dur = time.Duration(defaults.ForensicsMaxCaptureDurationSeconds) * time.Second
	}
	ring, _ := ringbuf.New[capture.RawPacket](ringCap) //nolint:errcheck // ringCap > 0.
	return &Recorder{
		dir:             filepath.Clean(opts.OutputDir),
		maxDiskBytes:    maxDisk,
		captureDuration: dur,
		ring:            ring,
	}
}

// Push copies pkt bytes into the bounded forensic ring buffer.
func (r *Recorder) Push(pkt capture.RawPacket) {
	if len(pkt.Data) == 0 {
		return
	}
	cp := make([]byte, len(pkt.Data))
	copy(cp, pkt.Data)
	r.ring.Push(capture.RawPacket{
		Timestamp: pkt.Timestamp.UTC(),
		Data:      cp,
	})
}

// DumpIncident writes up to CaptureDuration of packets (from packets if non-empty,
// otherwise from the internal ring buffer) into a Wireshark-compatible .pcap file
// and enforces MaxDiskBytes by deleting the oldest .pcap files first.
func (r *Recorder) DumpIncident(ctx context.Context, incidentID string, packets []capture.RawPacket) (path string, count int, err error) {
	if err := ctx.Err(); err != nil {
		return "", 0, fmt.Errorf("dump incident cancelled: %w", err)
	}
	if r.dir == "" || r.dir == "." {
		return "", 0, fmt.Errorf("forensics: output directory must be configured")
	}

	source := packets
	if len(source) == 0 {
		source = r.ring.Snapshot()
	}
	windowed := filterOpeningWindow(source, r.captureDuration)

	r.ioMu.Lock()
	defer r.ioMu.Unlock()

	if err := os.MkdirAll(r.dir, defaults.StateDirMode); err != nil {
		return "", 0, fmt.Errorf("create forensics dir: %w", err)
	}

	safeID := sanitizeFilename(incidentID)
	name := fmt.Sprintf("incident-%s-%d%s", safeID, time.Now().UTC().UnixNano(), pcapExt)
	outPath := filepath.Join(r.dir, name)

	if err := writePCAPFile(outPath, windowed); err != nil {
		return "", 0, err
	}
	if err := r.enforceDiskCapLocked(outPath); err != nil {
		return outPath, len(windowed), err
	}
	return outPath, len(windowed), nil
}

func filterOpeningWindow(pkts []capture.RawPacket, dur time.Duration) []capture.RawPacket {
	if len(pkts) == 0 || dur <= 0 {
		return pkts
	}
	start := pkts[0].Timestamp
	out := make([]capture.RawPacket, 0, len(pkts))
	for _, p := range pkts {
		if !start.IsZero() && !p.Timestamp.IsZero() && p.Timestamp.Sub(start) > dur {
			break
		}
		out = append(out, p)
	}
	return out
}

func writePCAPFile(path string, packets []capture.RawPacket) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, defaults.StoreFileMode)
	if err != nil {
		return fmt.Errorf("create pcap %q: %w", path, err)
	}
	bw := bufio.NewWriter(f)
	if hdrErr := writePCAPGlobalHeader(bw); hdrErr != nil {
		_ = f.Close()
		return hdrErr
	}
	for _, pkt := range packets {
		if pktErr := writePCAPPacket(bw, pkt); pktErr != nil {
			_ = f.Close()
			return pktErr
		}
	}
	if flushErr := bw.Flush(); flushErr != nil {
		_ = f.Close()
		return fmt.Errorf("flush pcap %q: %w", path, flushErr)
	}
	if closeErr := f.Close(); closeErr != nil {
		return fmt.Errorf("close pcap %q: %w", path, closeErr)
	}
	return nil
}

func writePCAPGlobalHeader(w io.Writer) error {
	hdr := struct {
		Magic    uint32
		Maj      uint16
		Min      uint16
		ThisZone int32
		SigFigs  uint32
		SnapLen  uint32
		Network  uint32
	}{
		Magic:   pcapMagicLittleEndian,
		Maj:     pcapVersionMajor,
		Min:     pcapVersionMinor,
		SnapLen: pcapDefaultSnapLen,
		Network: pcapLinkTypeEthernet,
	}
	if err := binary.Write(w, binary.LittleEndian, hdr); err != nil {
		return fmt.Errorf("write pcap global header: %w", err)
	}
	return nil
}

func writePCAPPacket(w io.Writer, pkt capture.RawPacket) error {
	data := pkt.Data
	if len(data) > int(pcapDefaultSnapLen) {
		data = data[:pcapDefaultSnapLen]
	}
	tsSec := clampUint32(pkt.Timestamp.Unix())
	tsUsec := clampUint32((pkt.Timestamp.Nanosecond() / nanosPerMicro) % microsPerSecond)
	n := clampUint32(len(data))

	rec := struct {
		Sec     uint32
		Usec    uint32
		InclLen uint32
		OrigLen uint32
	}{
		Sec:     tsSec,
		Usec:    tsUsec,
		InclLen: n,
		OrigLen: clampUint32(len(pkt.Data)),
	}
	if err := binary.Write(w, binary.LittleEndian, rec); err != nil {
		return fmt.Errorf("write pcap packet header: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write pcap packet payload: %w", err)
	}
	return nil
}

func (r *Recorder) enforceDiskCapLocked(keepPath string) error {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return fmt.Errorf("read forensics dir: %w", err)
	}
	type fileMeta struct {
		path    string
		size    int64
		modTime time.Time
	}
	var (
		files []fileMeta
		total int64
	)
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), pcapExt) {
			continue
		}
		info, infoErr := ent.Info()
		if infoErr != nil {
			continue
		}
		full := filepath.Join(r.dir, ent.Name())
		files = append(files, fileMeta{
			path:    full,
			size:    info.Size(),
			modTime: info.ModTime(),
		})
		total += info.Size()
	}
	if total <= r.maxDiskBytes {
		return nil
	}

	slices.SortFunc(files, func(a, b fileMeta) int {
		if c := a.modTime.Compare(b.modTime); c != 0 {
			return c
		}
		return cmp.Compare(a.path, b.path)
	})
	for _, f := range files {
		if total <= r.maxDiskBytes {
			break
		}
		if f.path == keepPath {
			continue
		}
		if rmErr := os.Remove(f.path); rmErr == nil {
			total -= f.size
		}
	}
	return nil
}

func sanitizeFilename(id string) string {
	var b strings.Builder
	for _, ch := range id {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			b.WriteRune(ch)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func clampUint32[T ~int | ~int64](v T) uint32 {
	if v <= 0 {
		return 0
	}
	if int64(v) > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}
