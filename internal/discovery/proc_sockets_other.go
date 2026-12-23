//go:build !linux

package discovery

// DiscoverExistingConns is a no-op outside Linux.
func DiscoverExistingConns(filterTgid, selfTgid uint32) []ExistingConn {
	return nil
}
