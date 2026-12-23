//go:build linux

package discovery

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func fileIdentity(path string) (string, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return path, true
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino), true
}

func scanProcOpenSSLLibs() []string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}

	var found []string
	seen := make(map[string]struct{})
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}

		mapsPath := filepath.Join("/proc", entry.Name(), "maps")
		f, err := os.Open(mapsPath)
		if err != nil {
			continue
		}

		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			mapped := parseProcMapsLine(scanner.Text())
			if mapped == "" {
				continue
			}
			resolved := resolveContainerPath(entry.Name(), mapped)
			if _, ok := seen[resolved]; !ok {
				seen[resolved] = struct{}{}
				found = append(found, resolved)
			}
		}
		_ = f.Close()
	}
	return found
}
