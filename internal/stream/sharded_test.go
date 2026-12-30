package stream

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
)

func TestShardedReassembler_DeterministicAndParallel(t *testing.T) {
	sr := NewShardedReassembler(4)
	if sr.NumShards() != 4 {
		t.Fatalf("NumShards = %d, want 4", sr.NumShards())
	}

	sample := ebpf.Event{Tgid: 1001, FD: 7, ConnSeq: 99}
	s1 := sr.ShardFor(sample)
	if s2 := sr.ShardFor(sample); s1 != s2 {
		t.Fatalf("ShardFor not deterministic: %d vs %d", s1, s2)
	}

	// Process 4 independent connections concurrently across their assigned shards.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			seq := uint64(id + 1)
			tgid := uint32(2000 + id)
			tuple := ebpf.SockTuple{
				SrcIP: netip.MustParseAddr("127.0.0.1"), DstIP: netip.MustParseAddr("127.0.0.1"),
				SrcPort: 8080, DstPort: uint16(50000 + id), Family: ebpf.AddrIPv4, Role: ebpf.RoleServer,
			}
			sr.Process(ebpf.Event{TsNs: 1, ConnSeq: seq, Tgid: tgid, FD: 5, EventType: ebpf.EventConnOpen, Comm: "svc", Tuple: tuple})
			sr.Process(ebpf.Event{TsNs: 2, ConnSeq: seq, Tgid: tgid, FD: 5, EventType: ebpf.EventDataRX, Payload: []byte("GET /fast HTTP/1.1\r\nHost: x\r\n\r\n")})
			txns := sr.Process(ebpf.Event{TsNs: 102, ConnSeq: seq, Tgid: tgid, FD: 5, EventType: ebpf.EventDataTX, Payload: []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")})
			if len(txns) != 1 || txns[0].LatencyNs != 100 {
				t.Errorf("unexpected txns for conn %d: %+v", id, txns)
			}
			sr.Process(ebpf.Event{TsNs: 200, ConnSeq: seq, Tgid: tgid, FD: 5, EventType: ebpf.EventConnClose})
		}(i)
	}
	wg.Wait()

	st := sr.Stats()
	if st.ParsedTxns != 4 || st.ActiveConns != 0 {
		t.Fatalf("unexpected aggregated stats: %+v", st)
	}
}

func TestShardedReassembler_GCShard(t *testing.T) {
	sr := NewShardedReassembler(2)
	evt := ebpf.Event{TsNs: 10, ConnSeq: 1, Tgid: 900, FD: 4, EventType: ebpf.EventConnOpen}
	idx := sr.ShardFor(evt)
	sr.ProcessShard(idx, evt)
	if sr.Stats().ActiveConns != 1 {
		t.Fatalf("expected 1 active conn before GCShard")
	}
	if evicted := sr.GCShard(idx, 10+DefaultIdleTimeoutNs+1, DefaultIdleTimeoutNs); evicted != 1 {
		t.Fatalf("GCShard evicted = %d, want 1", evicted)
	}
	if sr.Stats().ActiveConns != 0 {
		t.Fatalf("expected 0 active conns after GCShard")
	}
}
