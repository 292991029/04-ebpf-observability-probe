//go:build linux

package discovery

import (
	"fmt"
	"os"
)

func readContainerID(tgid uint32) string {
	if tgid == 0 {
		return ""
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", tgid))
	if err != nil {
		return ""
	}
	return ParseContainerIDFromCgroup(string(raw))
}
