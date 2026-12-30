package stream

import (
	"net/netip"
	"testing"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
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

func TestReassembler_RedisMySQLAndTLS(t *testing.T) {
	r := NewReassembler(WithSlowSQLThreshold(50 * time.Millisecond))

	// Redis over client connection.
	r.Process(ebpf.Event{
		TsNs: 10, ConnSeq: 10, Tgid: 3000, FD: 4,
		EventType: ebpf.EventConnOpen, Comm: "api-server",
		Tuple: ebpf.SockTuple{Role: ebpf.RoleClient},
	})
	r.Process(ebpf.Event{
		TsNs: 20, ConnSeq: 10, Tgid: 3000, FD: 4,
		EventType: ebpf.EventDataTX, Payload: []byte("*2\r\n$3\r\nGET\r\n$11\r\nuser:42:bio\r\n"),
	})
	rTxns := r.Process(ebpf.Event{
		TsNs: 520, ConnSeq: 10, Tgid: 3000, FD: 4,
		EventType: ebpf.EventDataRX, Payload: []byte("$3\r\nfoo\r\n"),
	})
	if len(rTxns) != 1 || rTxns[0].Protocol != protocol.ProtoRedis || rTxns[0].Endpoint != "GET user:*" {
		t.Fatalf("unexpected redis txns: %+v", rTxns)
	}

	// MySQL slow query over client connection.
	r.Process(ebpf.Event{
		TsNs: 1000, ConnSeq: 11, Tgid: 3000, FD: 5,
		EventType: ebpf.EventConnOpen, Comm: "api-server",
		Tuple: ebpf.SockTuple{Role: ebpf.RoleClient},
	})
	qPayload := append([]byte{0x03}, []byte("SELECT * FROM orders WHERE id = 7")...)
	qPkt := append([]byte{byte(len(qPayload)), 0x00, 0x00, 0x00}, qPayload...)
	r.Process(ebpf.Event{
		TsNs: 1_000_000, ConnSeq: 11, Tgid: 3000, FD: 5,
		EventType: ebpf.EventDataTX, Payload: qPkt,
	})
	mTxns := r.Process(ebpf.Event{
		TsNs: 80_000_000, ConnSeq: 11, Tgid: 3000, FD: 5,
		EventType: ebpf.EventDataRX, Payload: []byte{0x02, 0x00, 0x00, 0x01, 0x00, 0x00},
	})
	if len(mTxns) != 1 || mTxns[0].Protocol != protocol.ProtoMySQL || !mTxns[0].IsSlow || mTxns[0].Endpoint != "SELECT * FROM orders WHERE id = ?" {
		t.Fatalf("unexpected mysql txns: %+v", mTxns)
	}

	// HTTPS plaintext over OpenSSL TLS events.
	r.Process(ebpf.Event{
		TsNs: 2000, ConnSeq: 12, Tgid: 4000, FD: 6,
		EventType: ebpf.EventConnOpen, Comm: "curl",
		Tuple: ebpf.SockTuple{Role: ebpf.RoleClient},
	})
	r.Process(ebpf.Event{
		TsNs: 2100, ConnSeq: 12, Tgid: 4000, FD: 6, IsTLS: true,
		EventType: ebpf.EventTLSTX, Payload: []byte("GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n"),
	})
	tTxns := r.Process(ebpf.Event{
		TsNs: 3100, ConnSeq: 12, Tgid: 4000, FD: 6, IsTLS: true,
		EventType: ebpf.EventTLSRX, Payload: []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
	})
	if len(tTxns) != 1 || tTxns[0].Protocol != protocol.ProtoHTTP1 || !tTxns[0].IsTLS || tTxns[0].Endpoint != "/fast" {
		t.Fatalf("unexpected tls http txns: %+v", tTxns)
	}

	// Truncated MySQL ResultSet completes via OrigLen awareness.
	r.Process(ebpf.Event{
		TsNs: 10_000, ConnSeq: 13, Tgid: 3000, FD: 8,
		EventType: ebpf.EventConnOpen, Comm: "api-server",
		Tuple: ebpf.SockTuple{Role: ebpf.RoleClient},
	})
	q := append([]byte{0x03}, []byte("SELECT * FROM orders")...)
	qPkt = append([]byte{byte(len(q)), 0x00, 0x00, 0x00}, q...)
	r.Process(ebpf.Event{
		TsNs: 1_000_000, ConnSeq: 13, Tgid: 3000, FD: 8,
		EventType: ebpf.EventDataTX, OrigLen: uint32(len(qPkt)), Payload: qPkt,
	})
	partialResp := []byte{0x01, 0x00, 0x00, 0x01, 0x02}
	truncTxns := r.Process(ebpf.Event{
		TsNs: 70_000_000, ConnSeq: 13, Tgid: 3000, FD: 8,
		EventType: ebpf.EventDataRX, OrigLen: 4096, Payload: partialResp,
	})
	if len(truncTxns) != 1 || !truncTxns[0].IsSlow || truncTxns[0].Protocol != protocol.ProtoMySQL {
		t.Fatalf("expected truncated MySQL ResultSet to complete via Reassembler, got %+v", truncTxns)
	}
}

func TestReassembler_TLSUnlocksAfterCiphertextLockout(t *testing.T) {
	r := NewReassembler()
	tuple := ebpf.SockTuple{
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 443,
		DstPort: 54321,
		Family:  ebpf.AddrIPv4,
		Role:    ebpf.RoleServer,
	}
	r.Process(ebpf.Event{
		TsNs: 1, ConnSeq: 50, Tgid: 5000, FD: 9,
		EventType: ebpf.EventConnOpen, Comm: "nginx", Tuple: tuple,
	})

	// Simulate 4 pre-handshake ciphertext packets locking the connection as Unknown.
	for i := 0; i < 4; i++ {
		if txns := r.Process(ebpf.Event{
			TsNs: uint64(10 + i), ConnSeq: 50, Tgid: 5000, FD: 9,
			EventType: ebpf.EventDataRX, Payload: []byte{0x16, 0x03, 0x03, 0x00, 0x10},
		}); len(txns) != 0 {
			t.Fatalf("unexpected txn on ciphertext: %+v", txns)
		}
	}
	if r.Stats().UnknownConns != 1 {
		t.Fatalf("expected UnknownConns=1 before TLS plaintext, got %d", r.Stats().UnknownConns)
	}

	// OpenSSL plaintext events must clear lockedUnknown and sniff HTTPS cleanly.
	r.Process(ebpf.Event{
		TsNs: 100, ConnSeq: 50, Tgid: 5000, FD: 9, IsTLS: true,
		EventType: ebpf.EventTLSRX, Payload: []byte("GET /secure HTTP/1.1\r\nHost: localhost\r\n\r\n"),
	})
	txns := r.Process(ebpf.Event{
		TsNs: 350, ConnSeq: 50, Tgid: 5000, FD: 9, IsTLS: true,
		EventType: ebpf.EventTLSTX, Payload: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
	})
	if len(txns) != 1 || txns[0].Protocol != protocol.ProtoHTTP1 || !txns[0].IsTLS || txns[0].Endpoint != "/secure" {
		t.Fatalf("expected TLS HTTP txn after ciphertext lockout recovery, got %+v", txns)
	}
	if r.Stats().UnknownConns != 0 {
		t.Fatalf("expected UnknownConns decremented to 0 after TLS recovery, got %d", r.Stats().UnknownConns)
	}
}

func TestReassembler_MaxConnsEviction(t *testing.T) {
	r := NewReassembler(WithMaxConns(4))
	for i := 0; i < 10; i++ {
		r.Process(ebpf.Event{
			TsNs: uint64(100 + i), ConnSeq: uint64(i + 1), Tgid: 100, FD: int32(i + 3),
			EventType: ebpf.EventConnOpen,
		})
	}
	if got := r.Stats().ActiveConns; got > 4 {
		t.Fatalf("ActiveConns = %d, want <= 4", got)
	}
}
