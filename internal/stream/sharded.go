package stream

import (
	"sync"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

const maxShards = 16

type reasmShard struct {
	mu sync.Mutex
	r  *Reassembler
}

// ShardedReassembler partitions connections across N independent Reassembler shards
// by (tgid, fd, conn_seq) hash so per-connection ordering is preserved while L7 parsing
// scales across multiple CPU cores without a single global lock.
type ShardedReassembler struct {
	shards []reasmShard
}

func NewShardedReassembler(numShards int, opts ...Option) *ShardedReassembler {
	if numShards < 1 {
		numShards = 1
	}
	if numShards > maxShards {
		numShards = maxShards
	}

	shards := make([]reasmShard, numShards)
	for i := range shards {
		shards[i].r = NewReassembler(opts...)
	}
	return &ShardedReassembler{shards: shards}
}

func (s *ShardedReassembler) NumShards() int {
	return len(s.shards)
}

// ShardFor returns the deterministic shard index for a connection event.
func (s *ShardedReassembler) ShardFor(evt ebpf.Event) int {
	if len(s.shards) == 1 {
		return 0
	}
	// FNV-1a-style integer mixing on (tgid, fd, conn_seq).
	var h uint64 = 14695981039346656037
	const prime uint64 = 1099511628211

	h ^= uint64(evt.Tgid)
	h *= prime
	h ^= uint64(uint32(evt.FD))
	h *= prime
	h ^= evt.ConnSeq
	h *= prime
	return int(h % uint64(len(s.shards)))
}

func (s *ShardedReassembler) Process(evt ebpf.Event) []protocol.Transaction {
	return s.ProcessShard(s.ShardFor(evt), evt)
}

func (s *ShardedReassembler) ProcessShard(shard int, evt ebpf.Event) []protocol.Transaction {
	sh := &s.shards[shard]
	sh.mu.Lock()
	txns := sh.r.Process(evt)
	sh.mu.Unlock()
	return txns
}

func (s *ShardedReassembler) GCShard(shard int, nowNs, idleTimeoutNs uint64) int {
	sh := &s.shards[shard]
	sh.mu.Lock()
	evicted := sh.r.GC(nowNs, idleTimeoutNs)
	sh.mu.Unlock()
	return evicted
}

func (s *ShardedReassembler) GC(nowNs, idleTimeoutNs uint64) int {
	total := 0
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		total += sh.r.GC(nowNs, idleTimeoutNs)
		sh.mu.Unlock()
	}
	return total
}

func (s *ShardedReassembler) Stats() Stats {
	var total Stats
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		st := sh.r.Stats()
		sh.mu.Unlock()
		total.ActiveConns += st.ActiveConns
		total.StreamOverflows += st.StreamOverflows
		total.UnknownConns += st.UnknownConns
		total.ParsedTxns += st.ParsedTxns
	}
	return total
}
