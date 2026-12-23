package stream

import (
	"net/netip"
	"testing"

	"github.com/mini-pixie/ebpf-observability-probe/internal/ebpf"
)

func TestReassembler_HTTPLifecycleAndGC(t *testing.T) {
	r := NewReassembler()
	tuple := ebpf.SockTuple{
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 8080,
		DstPort: 50000,
		Family:  ebpf.AddrIPv4,
		Role:    ebpf.RoleServer,
	}

	r.Process(ebpf.Event{
		TsNs: 100, CgroupID: 77, ConnSeq: 1, Tgid: 1000, FD: 5,
		EventType: ebpf.EventConnOpen, Comm: "nginx", Tuple: tuple,
	})

	// Fragmented HTTP request.
	if txns := r.Process(ebpf.Event{
		TsNs: 200, ConnSeq: 1, Tgid: 1000, FD: 5,
		EventType: ebpf.EventDataRX, Payload: []byte("GET /users/99 "),
	}); len(txns) != 0 {
		t.Fatalf("unexpected early txn: %+v", txns)
	}
	if txns := r.Process(ebpf.Event{
		TsNs: 220, ConnSeq: 1, Tgid: 1000, FD: 5,
		EventType: ebpf.EventDataRX, Payload: []byte("HTTP/1.1\r\nHost: demo\r\n\r\n"),
	}); len(txns) != 0 {
		t.Fatalf("unexpected txn before response: %+v", txns)
	}

	txns := r.Process(ebpf.Event{
		TsNs: 1220, ConnSeq: 1, Tgid: 1000, FD: 5,
		EventType: ebpf.EventDataTX, Payload: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
	})
	if len(txns) != 1 {
		t.Fatalf("expected 1 txn, got %d", len(txns))
	}
	if txns[0].Endpoint != "/users/:id" || txns[0].Comm != "nginx" || txns[0].CgroupID != 77 || txns[0].LatencyNs != 1000 {
		t.Fatalf("unexpected txn: %+v", txns[0])
	}

	// Close clears active connection.
	r.Process(ebpf.Event{TsNs: 2000, ConnSeq: 1, Tgid: 1000, FD: 5, EventType: ebpf.EventConnClose})
	if r.Stats().ActiveConns != 0 || r.Stats().ParsedTxns != 1 {
		t.Fatalf("unexpected stats after close: %+v", r.Stats())
	}

	// Stale connection gets evicted by GC.
	r.Process(ebpf.Event{TsNs: 10_000, ConnSeq: 2, Tgid: 1000, FD: 6, EventType: ebpf.EventConnOpen})
	if evicted := r.GC(10_000+DefaultIdleTimeoutNs+1, DefaultIdleTimeoutNs); evicted != 1 {
		t.Fatalf("expected 1 evicted conn, got %d", evicted)
	}
	if r.Stats().ActiveConns != 0 {
		t.Fatalf("expected 0 active conns after GC, got %d", r.Stats().ActiveConns)
	}
}

func TestReassembler_UnknownProtocolLockout(t *testing.T) {
	r := NewReassembler()
	for i := 0; i < 4; i++ {
		txns := r.Process(ebpf.Event{
			TsNs: uint64(i * 10), ConnSeq: 9, Tgid: 2000, FD: 3,
			EventType: ebpf.EventDataRX, Payload: []byte{0x16, 0x03, 0x01, 0x00, 0x05},
		})
		if len(txns) != 0 {
			t.Fatalf("expected no txns for unknown protocol")
		}
	}
	if r.Stats().UnknownConns != 1 {
		t.Fatalf("expected UnknownConns=1, got %d", r.Stats().UnknownConns)
	}
}
