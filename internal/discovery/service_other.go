//go:build !linux

package discovery

func readContainerID(tgid uint32) string {
	return ""
}
