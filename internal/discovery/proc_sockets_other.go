//go:build !linux

package discovery

// DiscoverExistingConns is a no-op outside Linux.
func DiscoverExistingConns(filterTgid uint32, filterCgroupID uint64, selfTgid uint32) []ExistingConn {
	return nil
}
