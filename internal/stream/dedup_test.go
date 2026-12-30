package stream

import (
	"net/netip"
	"testing"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
)

func TestSameHostDedup(t *testing.T) {
	d := NewSameHostDedup(5 * time.Second)
	now := time.Unix(1000, 0)

	serverTuple := ebpf.SockTuple{
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 8081,
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		DstPort: 54321,
		Role:    ebpf.RoleServer,
	}
	clientTuple := ebpf.SockTuple{
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 54321,
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		DstPort: 8081,
		Role:    ebpf.RoleClient,
	}
	remoteTuple := ebpf.SockTuple{
		SrcIP:   netip.MustParseAddr("10.0.0.2"),
		SrcPort: 54321,
		DstIP:   netip.MustParseAddr("10.0.0.99"),
		DstPort: 443,
		Role:    ebpf.RoleClient,
	}

	if d.IsMirroredClient(clientTuple, now) {
		t.Fatalf("expected false before server observation")
	}

	d.ObserveServer(serverTuple, now)
	if !d.IsMirroredClient(clientTuple, now.Add(time.Second)) {
		t.Fatalf("expected mirrored client to be suppressed")
	}
	if d.IsMirroredClient(remoteTuple, now.Add(time.Second)) {
		t.Fatalf("remote client must not be suppressed")
	}
	if d.IsMirroredClient(clientTuple, now.Add(6*time.Second)) {
		t.Fatalf("expected dedup entry to expire after TTL")
	}
}
