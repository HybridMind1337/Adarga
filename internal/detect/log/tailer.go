package log

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/hybridmind1337/adarga/internal/defaults"
)

// FileTailer reads newly appended lines from a log file while transparently
// handling logrotate truncation or file replacement (new inode/file identity).
type FileTailer struct {
	path string

	mu          sync.Mutex
	offset      int64
	lastInfo    os.FileInfo
	initialized bool
}

// NewFileTailer constructs a rotation-safe tailer for path. If fromEnd is true,
// the first ReadNewLines call seeks to EOF so historical entries are not replayed.
func NewFileTailer(path string, fromEnd bool) *FileTailer {
	return &FileTailer{
		path:        filepath.Clean(path),
		initialized: !fromEnd,
	}
}

// ReadNewLines returns all complete lines appended since the previous call.
// Returns nil, nil if the file does not exist yet or has no new lines.
func (t *FileTailer) ReadNewLines() ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	f, err := os.Open(t.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open log %q: %w", t.path, err)
	}
	defer func() { _ = f.Close() }()

	info, statErr := f.Stat()
	if statErr != nil {
		return nil, fmt.Errorf("stat log %q: %w", t.path, statErr)
	}

	if !t.initialized {
		t.offset = info.Size()
		t.lastInfo = info
		t.initialized = true
		return nil, nil
	}

	// Detect logrotate replacement or copytruncate reset.
	if (t.lastInfo != nil && !os.SameFile(t.lastInfo, info)) || info.Size() < t.offset {
		t.offset = 0
	}
	t.lastInfo = info

	if info.Size() == t.offset {
		return nil, nil
	}
	return t.readFromOffset(f)
}

func (t *FileTailer) readFromOffset(f *os.File) ([]string, error) {
	if _, seekErr := f.Seek(t.offset, io.SeekStart); seekErr != nil {
		return nil, fmt.Errorf("seek log %q: %w", t.path, seekErr)
	}

	reader := bufio.NewReaderSize(f, defaults.LogMaxLineBytes)
	var lines []string
	var consumed int64
	for {
		line, readErr := reader.ReadString('\n')
		if line != "" && readErr == nil {
			consumed += int64(len(line))
			if len(line) <= defaults.LogMaxLineBytes {
				lines = append(lines, strings.TrimRight(line, "\r\n"))
			}
			continue
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			t.offset += consumed
			return lines, fmt.Errorf("read log %q: %w", t.path, readErr)
		}
	}

	t.offset += consumed
	return lines, nil
}

type tailerPool struct {
	mu      sync.Mutex
	tailers map[string]*FileTailer
}

func newTailerPool() *tailerPool {
	return &tailerPool{tailers: make(map[string]*FileTailer)}
}

// ReadPaths returns all newly appended lines across paths, creating fromEnd
// FileTailer instances on first observation of each path.
func (p *tailerPool) ReadPaths(paths []string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	var all []string
	for _, path := range paths {
		if path == "" {
			continue
		}
		t, ok := p.tailers[path]
		if !ok {
			t = NewFileTailer(path, true)
			p.tailers[path] = t
		}
		lines, err := t.ReadNewLines()
		if err != nil || len(lines) == 0 {
			continue
		}
		all = append(all, lines...)
	}
	return all
}
