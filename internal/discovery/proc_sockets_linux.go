//go:build linux

package discovery

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	roleClient uint8 = 1
	roleServer uint8 = 2
)

type netNSTable struct {
	established map[uint64]ProcSocket
	listenPorts map[uint16]struct{}
}

// DiscoverExistingConns scans /proc for already-ESTABLISHED TCP sockets belonging to
// target processes matching filterTgid and filterCgroupID (0 disables each filter).
func DiscoverExistingConns(filterTgid uint32, filterCgroupID uint64, selfTgid uint32) []ExistingConn {
	var pids []string
	if filterTgid != 0 {
		pids = []string{strconv.FormatUint(uint64(filterTgid), 10)}
	} else {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return nil
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			pidNum, err := strconv.ParseUint(entry.Name(), 10, 32)
			if err != nil || uint32(pidNum) == selfTgid {
				continue
			}
			pids = append(pids, entry.Name())
		}
	}

	netCache := make(map[string]netNSTable)
	var out []ExistingConn
	for _, pidStr := range pids {
		pid64, err := strconv.ParseUint(pidStr, 10, 32)
		if err != nil || uint32(pid64) == selfTgid {
			continue
		}
		tgid := uint32(pid64)
		if filterCgroupID != 0 {
			cgID, ok := processCgroupID(pidStr)
			if !ok || cgID != filterCgroupID {
				continue
			}
		}

		nsLink, err := os.Readlink(filepath.Join("/proc", pidStr, "ns", "net"))
		if err != nil {
			nsLink = "pid:" + pidStr
		}
		tbl, cached := netCache[nsLink]
		if !cached {
			tbl = loadNetTable(pidStr)
			netCache[nsLink] = tbl
		}
		if len(tbl.established) == 0 {
			continue
		}

		fdDir := filepath.Join("/proc", pidStr, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fdEntry := range fds {
			fdNum, err := strconv.Atoi(fdEntry.Name())
			if err != nil || fdNum < 0 {
				continue
			}
			target, err := os.Readlink(filepath.Join(fdDir, fdEntry.Name()))
			if err != nil {
				continue
			}
			inode, ok := ParseSocketInode(target)
			if !ok {
				continue
			}
			sock, found := tbl.established[inode]
			if !found {
				continue
			}
			role := roleClient
			if _, isListen := tbl.listenPorts[sock.SrcPort]; isListen {
				role = roleServer
			}
			out = append(out, ExistingConn{
				Tgid:    tgid,
				FD:      int32(fdNum),
				Family:  sock.Family,
				Role:    role,
				SrcIP:   sock.SrcIP,
				DstIP:   sock.DstIP,
				SrcPort: sock.SrcPort,
				DstPort: sock.DstPort,
			})
		}
	}
	return out
}

func processCgroupID(pidStr string) (uint64, bool) {
	raw, err := os.ReadFile(filepath.Join("/proc", pidStr, "cgroup"))
	if err != nil {
		return 0, false
	}
	rel, ok := ParseCgroupV2RelPath(string(raw))
	if !ok {
		return 0, false
	}
	rel = strings.TrimPrefix(filepath.Clean("/"+rel), "/")
	fi, err := os.Stat(filepath.Join("/sys/fs/cgroup", rel))
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Ino, true
}

func loadNetTable(pidStr string) netNSTable {
	tbl := netNSTable{
		established: make(map[uint64]ProcSocket),
		listenPorts: make(map[uint16]struct{}),
	}
	for _, spec := range []struct {
		file string
		ipv6 bool
	}{
		{"tcp", false},
		{"tcp6", true},
	} {
		raw, err := os.ReadFile(filepath.Join("/proc", pidStr, "net", spec.file))
		if err != nil {
			continue
		}
		est, lis := ParseProcNetTCP(string(raw), spec.ipv6)
		for inode, s := range est {
			tbl.established[inode] = s
		}
		for port := range lis {
			tbl.listenPorts[port] = struct{}{}
		}
	}
	return tbl
}
