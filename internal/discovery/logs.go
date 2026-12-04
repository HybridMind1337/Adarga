package discovery

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const maxConfigIncludeDepth = 8

// DiscoverLogs scans standard web server (nginx, apache2/httpd), SSH auth log
// paths, and journald availability without assuming hardcoded paths alone.
func DiscoverLogs(root string) []LogSource {
	seen := make(map[string]struct{})
	var sources []LogSource

	add := func(src LogSource) {
		key := src.Format.String() + "|" + src.Path + "|" + src.Unit
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		sources = append(sources, src)
	}

	for _, s := range parseNginxConfigTree(filepath.Join(root, "etc", "nginx", "nginx.conf")) {
		add(s)
	}
	for _, apacheConf := range []string{
		filepath.Join(root, "etc", "apache2", "apache2.conf"),
		filepath.Join(root, "etc", "httpd", "conf", "httpd.conf"),
	} {
		for _, s := range parseApacheConfigTree(apacheConf) {
			add(s)
		}
	}

	for _, authPath := range []string{
		filepath.Join(root, "var", "log", "auth.log"),
		filepath.Join(root, "var", "log", "secure"),
	} {
		if _, err := os.Stat(authPath); err == nil {
			add(LogSource{Path: authPath, Format: LogFormatSSHAuth})
		}
	}

	if root == "/" {
		if _, err := exec.LookPath("journalctl"); err == nil {
			add(LogSource{Path: "journald", Format: LogFormatJournald, Unit: "sshd"})
		}
	}

	return sources
}

func parseNginxConfigTree(confPath string) []LogSource {
	visited := make(map[string]struct{})
	var out []LogSource
	walkNginxFile(confPath, 0, visited, &out)
	return out
}

func walkNginxFile(path string, depth int, visited map[string]struct{}, out *[]LogSource) {
	if depth > maxConfigIncludeDepth {
		return
	}
	clean := filepath.Clean(path)
	if _, ok := visited[clean]; ok {
		return
	}
	visited[clean] = struct{}{}

	raw, err := os.ReadFile(clean)
	if err != nil {
		return
	}

	baseDir := filepath.Dir(clean)
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := stripConfigComment(line)
		if trimmed == "" {
			continue
		}
		trimmed = strings.TrimSuffix(trimmed, ";")
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}

		switch fields[0] {
		case "access_log":
			if p := cleanLogTarget(fields[1]); p != "" {
				*out = append(*out, LogSource{Path: p, Format: LogFormatNginxAccess})
			}
		case "error_log":
			if p := cleanLogTarget(fields[1]); p != "" {
				*out = append(*out, LogSource{Path: p, Format: LogFormatNginxError})
			}
		case "include":
			pattern := fields[1]
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(baseDir, pattern)
			}
			matches, globErr := filepath.Glob(pattern)
			if globErr != nil {
				continue
			}
			for _, m := range matches {
				walkNginxFile(m, depth+1, visited, out)
			}
		}
	}
}

func parseApacheConfigTree(confPath string) []LogSource {
	visited := make(map[string]struct{})
	var out []LogSource
	walkApacheFile(confPath, 0, visited, &out)
	return out
}

func walkApacheFile(path string, depth int, visited map[string]struct{}, out *[]LogSource) {
	if depth > maxConfigIncludeDepth {
		return
	}
	clean := filepath.Clean(path)
	if _, ok := visited[clean]; ok {
		return
	}
	visited[clean] = struct{}{}

	raw, err := os.ReadFile(clean)
	if err != nil {
		return
	}

	baseDir := filepath.Dir(clean)
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := stripConfigComment(line)
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}

		switch strings.ToLower(fields[0]) {
		case "customlog":
			if p := cleanLogTarget(fields[1]); p != "" {
				*out = append(*out, LogSource{Path: p, Format: LogFormatApacheAccess})
			}
		case "errorlog":
			if p := cleanLogTarget(fields[1]); p != "" {
				*out = append(*out, LogSource{Path: p, Format: LogFormatApacheError})
			}
		case "include", "includeoptional":
			pattern := strings.Trim(fields[1], `"'`)
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(baseDir, pattern)
			}
			matches, globErr := filepath.Glob(pattern)
			if globErr != nil {
				continue
			}
			for _, m := range matches {
				walkApacheFile(m, depth+1, visited, out)
			}
		}
	}
}

func stripConfigComment(line string) string {
	trimmed := strings.TrimSpace(line)
	if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}

	return trimmed
}

func cleanLogTarget(raw string) string {
	target := strings.Trim(raw, `"'`)
	if target == "" || target == "off" || target == "/dev/null" ||
		strings.HasPrefix(target, "syslog:") || strings.HasPrefix(target, "|") ||
		strings.Contains(target, "$") {
		return ""
	}

	return target
}
