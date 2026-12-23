package discovery

import (
	"debug/elf"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var targetOpenSSLSymbols = []string{
	"SSL_write",
	"SSL_write_ex",
	"SSL_read",
	"SSL_read_ex",
	"SSL_do_handshake",
	"SSL_accept",
	"SSL_connect",
	"SSL_free",
}

var defaultOpenSSLPaths = []string{
	"/lib/x86_64-linux-gnu/libssl.so.3",
	"/usr/lib/x86_64-linux-gnu/libssl.so.3",
	"/lib/x86_64-linux-gnu/libssl.so.1.1",
	"/usr/lib/x86_64-linux-gnu/libssl.so.1.1",
	"/lib/aarch64-linux-gnu/libssl.so.3",
	"/usr/lib/aarch64-linux-gnu/libssl.so.3",
	"/lib/aarch64-linux-gnu/libssl.so.1.1",
	"/usr/lib/aarch64-linux-gnu/libssl.so.1.1",
	"/usr/lib64/libssl.so.3",
	"/usr/lib64/libssl.so.1.1",
	"/lib/libssl.so.3",
	"/usr/lib/libssl.so.3",
}

// OpenSSLLib describes a deduplicated libssl shared object and its exported target symbols.
type OpenSSLLib struct {
	Path    string
	Symbols []string
}

// FilterTargetSymbols keeps only supported OpenSSL read/write symbols, preserving order and uniqueness.
func FilterTargetSymbols(available []string) []string {
	set := make(map[string]struct{}, len(available))
	for _, s := range available {
		set[s] = struct{}{}
	}
	var matched []string
	for _, target := range targetOpenSSLSymbols {
		if _, ok := set[target]; ok {
			matched = append(matched, target)
		}
	}
	return matched
}

// InspectOpenSSLSymbols opens an ELF shared library and returns supported SSL_read/write[_ex] symbols.
func InspectOpenSSLSymbols(path string) ([]string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	syms, err := f.DynamicSymbols()
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(syms))
	for _, sym := range syms {
		if sym.Section == elf.SHN_UNDEF {
			continue
		}
		if sym.Name != "" && !slices.Contains(names, sym.Name) {
			names = append(names, sym.Name)
		}
	}
	return FilterTargetSymbols(names), nil
}

// DiscoverOpenSSLLibs discovers host and container libssl.so instances, deduplicating by file identity.
func DiscoverOpenSSLLibs(explicit []string) []OpenSSLLib {
	var candidates []string
	for _, p := range explicit {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			candidates = append(candidates, trimmed)
		}
	}
	candidates = append(candidates, defaultOpenSSLPaths...)
	candidates = append(candidates, scanProcOpenSSLLibs()...)

	seenID := make(map[string]struct{})
	var libs []OpenSSLLib
	for _, path := range candidates {
		id, ok := fileIdentity(path)
		if !ok {
			continue
		}
		if _, dup := seenID[id]; dup {
			continue
		}
		syms, err := InspectOpenSSLSymbols(path)
		if err != nil || len(syms) == 0 {
			continue
		}
		seenID[id] = struct{}{}
		libs = append(libs, OpenSSLLib{
			Path:    path,
			Symbols: syms,
		})
	}
	return libs
}

// parseProcMapsLine extracts a libssl.so path from one /proc/<pid>/maps line,
// preserving paths that contain spaces.
func parseProcMapsLine(line string) string {
	s := strings.TrimSpace(line)
	// Skip the first 5 whitespace-separated fields: addr, perms, offset, dev, inode.
	for i := 0; i < 5; i++ {
		sp := strings.IndexAny(s, " \t")
		if sp < 0 {
			return ""
		}
		s = strings.TrimLeft(s[sp:], " \t")
	}
	if s == "" || strings.Contains(s, "(deleted)") {
		return ""
	}
	base := filepath.Base(s)
	if strings.HasPrefix(base, "libssl.so") {
		return s
	}
	return ""
}

func resolveContainerPath(pid string, mappedPath string) string {
	if mappedPath == "" {
		return ""
	}
	candidate := filepath.Join("/proc", pid, "root", strings.TrimPrefix(mappedPath, "/"))
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	return mappedPath
}
