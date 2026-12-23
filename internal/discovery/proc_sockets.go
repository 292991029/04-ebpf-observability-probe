package discovery

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

// ExistingConn represents an already-ESTABLISHED TCP socket discovered from procfs
// so long-lived pools (MySQL/Redis/Keep-Alive) are traced without waiting for reconnects.
type ExistingConn struct {
	Tgid    uint32
	FD      int32
	Family  uint8
	Role    uint8
	SrcIP   [16]byte
	DstIP   [16]byte
	SrcPort uint16
	DstPort uint16
}

type ProcSocket struct {
	Inode   uint64
	Family  uint8
	SrcIP   [16]byte
	DstIP   [16]byte
	SrcPort uint16
	DstPort uint16
}

// ParseCgroupV2RelPath extracts the cgroup v2 relative path from /proc/<pid>/cgroup
// (the unified hierarchy entry starting with "0::").
func ParseCgroupV2RelPath(content string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "0::") {
			return strings.TrimPrefix(line, "0::"), true
		}
	}
	return "", false
}

// ParseSocketInode extracts the numeric inode from a /proc/<pid>/fd/<fd> symlink like "socket:[12345]".
func ParseSocketInode(linkTarget string) (uint64, bool) {
	if !strings.HasPrefix(linkTarget, "socket:[") || !strings.HasSuffix(linkTarget, "]") {
		return 0, false
	}
	raw := linkTarget[len("socket:[") : len(linkTarget)-1]
	inode, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return inode, true
}

// ParseProcNetTCP parses /proc/<pid>/net/tcp or tcp6 content, returning ESTABLISHED (01)
// sockets keyed by inode and the set of LISTEN (0A) local ports for client/server role inference.
func ParseProcNetTCP(content string, ipv6 bool) (map[uint64]ProcSocket, map[uint16]struct{}) {
	established := make(map[uint64]ProcSocket)
	listenPorts := make(map[uint16]struct{})

	lines := strings.Split(content, "\n")
	for _, line := range lines[min(1, len(lines)):] {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		state := strings.ToUpper(fields[3])
		if state != "01" && state != "0A" {
			continue
		}

		srcIP, srcPort, ok := parseProcAddrPort(fields[1], ipv6)
		if !ok {
			continue
		}
		if state == "0A" {
			listenPorts[srcPort] = struct{}{}
			continue
		}

		dstIP, dstPort, ok := parseProcAddrPort(fields[2], ipv6)
		if !ok {
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || inode == 0 {
			continue
		}

		var family uint8 = 2 // AF_INET
		if ipv6 {
			family = 10 // AF_INET6
		}
		established[inode] = ProcSocket{
			Inode:   inode,
			Family:  family,
			SrcIP:   srcIP,
			DstIP:   dstIP,
			SrcPort: srcPort,
			DstPort: dstPort,
		}
	}
	return established, listenPorts
}

func parseProcAddrPort(raw string, ipv6 bool) ([16]byte, uint16, bool) {
	var ip [16]byte
	ipHex, portHex, found := strings.Cut(raw, ":")
	if !found {
		return ip, 0, false
	}

	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return ip, 0, false
	}

	decoded, err := hex.DecodeString(ipHex)
	if err != nil {
		return ip, 0, false
	}

	if !ipv6 {
		if len(decoded) != 4 {
			return ip, 0, false
		}
		// /proc/net/tcp stores IPv4 as a 32-bit little-endian integer; convert to network byte order.
		u32 := binary.BigEndian.Uint32(decoded)
		binary.LittleEndian.PutUint32(ip[:4], u32)
		return ip, uint16(portVal), true
	}

	if len(decoded) != 16 {
		return ip, 0, false
	}
	// /proc/net/tcp6 stores four 32-bit little-endian words; reverse bytes inside each 4-byte word.
	for i := 0; i < 16; i += 4 {
		ip[i] = decoded[i+3]
		ip[i+1] = decoded[i+2]
		ip[i+2] = decoded[i+1]
		ip[i+3] = decoded[i]
	}
	return ip, uint16(portVal), true
}

func formatProcIP(raw [16]byte, ipv6 bool) netip.Addr {
	if !ipv6 {
		var ip4 [4]byte
		copy(ip4[:], raw[:4])
		return netip.AddrFrom4(ip4)
	}
	addr := netip.AddrFrom16(raw)
	if addr.Is4In6() {
		return addr.Unmap()
	}
	return addr
}
