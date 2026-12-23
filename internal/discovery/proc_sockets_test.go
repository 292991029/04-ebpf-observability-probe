package discovery

import (
	"net/netip"
	"testing"
)

func TestParseSocketInode(t *testing.T) {
	inode, ok := ParseSocketInode("socket:[987654]")
	if !ok || inode != 987654 {
		t.Fatalf("got (%d, %v), want (987654, true)", inode, ok)
	}
	if _, ok := ParseSocketInode("/var/log/nginx/access.log"); ok {
		t.Fatalf("expected non-socket link to fail")
	}
	if _, ok := ParseSocketInode("socket:[abc]"); ok {
		t.Fatalf("expected malformed inode to fail")
	}
}

func TestParseProcNetTCP_IPv4(t *testing.T) {
	sample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10001 1 00000000 100 0 0 10 0
   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 20002 1 00000000 20 4 30 10 -1
   2: 0200000A:D431 0500000A:0CEA 06 00000000:00000000 00:00000000 00000000     0        0 30003 1 00000000
`
	est, lis := ParseProcNetTCP(sample, false)
	if _, ok := lis[8080]; !ok {
		t.Fatalf("expected LISTEN port 8080, got %+v", lis)
	}
	if len(est) != 1 {
		t.Fatalf("expected 1 ESTABLISHED socket (TIME_WAIT ignored), got %d", len(est))
	}
	s := est[20002]
	if formatProcIP(s.SrcIP, false) != netip.MustParseAddr("127.0.0.1") || s.SrcPort != 8080 {
		t.Fatalf("unexpected src: %v:%d", formatProcIP(s.SrcIP, false), s.SrcPort)
	}
	if formatProcIP(s.DstIP, false) != netip.MustParseAddr("127.0.0.1") || s.DstPort != 50000 {
		t.Fatalf("unexpected dst: %v:%d", formatProcIP(s.DstIP, false), s.DstPort)
	}
}

func TestParseProcNetTCP_IPv6Mapped(t *testing.T) {
	// ::ffff:127.0.0.1 encoded as four 32-bit little-endian words: 00000000 00000000 FFFF0000 0100007F
	sample := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000100007F:0CEA 0000000000000000FFFF00000100007F:C000 01 00000000:00000000 00:00000000 00000000     0        0 55555 1 00000000
`
	est, _ := ParseProcNetTCP(sample, true)
	if len(est) != 1 {
		t.Fatalf("expected 1 IPv6 socket, got %d", len(est))
	}
	s := est[55555]
	if formatProcIP(s.SrcIP, true) != netip.MustParseAddr("127.0.0.1") || s.SrcPort != 3306 || s.DstPort != 49152 {
		t.Fatalf("unexpected IPv6-mapped socket: %v:%d -> :%d", formatProcIP(s.SrcIP, true), s.SrcPort, s.DstPort)
	}
}

func TestParseCgroupV2RelPath(t *testing.T) {
	rel, ok := ParseCgroupV2RelPath("12:memory:/docker/abc\n0::/system.slice/nginx.service\n")
	if !ok || rel != "/system.slice/nginx.service" {
		t.Fatalf("got (%q, %v), want (/system.slice/nginx.service, true)", rel, ok)
	}
	if _, ok := ParseCgroupV2RelPath("12:memory:/docker/abc\n"); ok {
		t.Fatalf("expected false when no cgroup v2 entry exists")
	}
}
