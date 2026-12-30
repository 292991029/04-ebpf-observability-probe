package stream

import (
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol/http1"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol/mysql"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol/redis"
)

const (
	DefaultIdleTimeoutNs = uint64(60_000_000_000) // 60s
	DefaultMaxConns      = 16384
	maxSniffAttempts     = 3
	evictSampleLimit     = 64
)

type ConnKey struct {
	Tgid    uint32
	FD      int32
	ConnSeq uint64
}

type Stats struct {
	ActiveConns     int
	StreamOverflows uint64
	UnknownConns    uint64
	ParsedTxns      uint64
}

type connState struct {
	tuple         ebpf.SockTuple
	comm          string
	cgroupID      uint64
	lastTsNs      uint64
	proto         protocol.Protocol
	isTLS         bool
	sniffAttempts int
	lockedUnknown bool
	parser        protocol.Parser
}

// Reassembler maintains per-connection L7 parser state keyed by (tgid, fd, conn_seq).
type Reassembler struct {
	conns              map[ConnKey]*connState
	stats              Stats
	slowSQLThresholdNs uint64
	maxConns           int
}

type Option func(*Reassembler)

func WithSlowSQLThreshold(d time.Duration) Option {
	return func(r *Reassembler) {
		if d > 0 {
			r.slowSQLThresholdNs = uint64(d.Nanoseconds())
		}
	}
}

func WithMaxConns(n int) Option {
	return func(r *Reassembler) {
		if n > 0 {
			r.maxConns = n
		}
	}
}

func NewReassembler(opts ...Option) *Reassembler {
	r := &Reassembler{
		conns:              make(map[ConnKey]*connState),
		slowSQLThresholdNs: mysql.DefaultSlowThresholdNs,
		maxConns:           DefaultMaxConns,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

func (r *Reassembler) Stats() Stats {
	s := r.stats
	s.ActiveConns = len(r.conns)
	return s
}

// Process handles a single eBPF event and returns any newly completed L7 transactions.
func (r *Reassembler) Process(evt ebpf.Event) []protocol.Transaction {
	key := ConnKey{
		Tgid:    evt.Tgid,
		FD:      evt.FD,
		ConnSeq: evt.ConnSeq,
	}

	switch evt.EventType {
	case ebpf.EventConnOpen:
		if _, exists := r.conns[key]; !exists && r.maxConns > 0 && len(r.conns) >= r.maxConns {
			r.evictOne()
		}
		r.conns[key] = &connState{
			tuple:    evt.Tuple,
			comm:     evt.Comm,
			cgroupID: evt.CgroupID,
			lastTsNs: evt.TsNs,
		}
		return nil

	case ebpf.EventConnClose:
		delete(r.conns, key)
		return nil

	case ebpf.EventDataTX, ebpf.EventDataRX, ebpf.EventTLSTX, ebpf.EventTLSRX:
		if len(evt.Payload) == 0 {
			return nil
		}
		st := r.getOrCreate(key, evt)
		st.lastTsNs = evt.TsNs
		if evt.Tuple.Role != ebpf.RoleUnknown && st.tuple.Role == ebpf.RoleUnknown {
			st.tuple = evt.Tuple
		}

		// Transitioning from pre-TLS handshake ciphertext into OpenSSL plaintext
		// events must unlock the stream so HTTPS traffic is never permanently dropped.
		isTLSEvt := evt.EventType == ebpf.EventTLSTX || evt.EventType == ebpf.EventTLSRX
		if isTLSEvt && !st.isTLS {
			st.isTLS = true
			if st.proto == protocol.ProtoUnknown {
				if st.lockedUnknown && r.stats.UnknownConns > 0 {
					r.stats.UnknownConns--
				}
				st.lockedUnknown = false
				st.sniffAttempts = 0
			}
		}
		if st.lockedUnknown {
			return nil
		}

		if st.proto == protocol.ProtoUnknown {
			st.sniffAttempts++
			detected := protocol.Sniff(evt.Payload)
			switch detected {
			case protocol.ProtoHTTP1:
				st.proto = detected
				st.parser = http1.NewParser()
			case protocol.ProtoRedis:
				st.proto = detected
				st.parser = redis.NewParser()
			case protocol.ProtoMySQL:
				st.proto = detected
				st.parser = mysql.NewParser(r.slowSQLThresholdNs)
			default:
				if st.sniffAttempts >= maxSniffAttempts {
					st.lockedUnknown = true
					r.stats.UnknownConns++
				}
				return nil
			}
		}

		if st.parser == nil {
			return nil
		}

		dir := protocol.DirRX
		if evt.EventType == ebpf.EventDataTX || evt.EventType == ebpf.EventTLSTX {
			dir = protocol.DirTX
		}

		var prevOverflows uint64
		if rep, ok := st.parser.(protocol.OverflowReporter); ok {
			prevOverflows = rep.OverflowCount()
		} else if hp, ok := st.parser.(*http1.Parser); ok {
			prevOverflows = hp.Overflows
		}

		var txns []protocol.Transaction
		var err error
		if ta, ok := st.parser.(protocol.TruncationAwareParser); ok {
			txns, err = ta.FeedChunk(dir, st.tuple.Role, evt.Payload, evt.OrigLen, evt.TsNs)
		} else {
			txns, err = st.parser.Feed(dir, st.tuple.Role, evt.Payload, evt.TsNs)
		}
		if rep, ok := st.parser.(protocol.OverflowReporter); ok {
			if cur := rep.OverflowCount(); cur > prevOverflows {
				r.stats.StreamOverflows += cur - prevOverflows
			}
		} else if hp, ok := st.parser.(*http1.Parser); ok && hp.Overflows > prevOverflows {
			r.stats.StreamOverflows += hp.Overflows - prevOverflows
		}
		if err != nil || len(txns) == 0 {
			return nil
		}

		for i := range txns {
			txns[i].Comm = st.comm
			txns[i].Tgid = key.Tgid
			txns[i].CgroupID = st.cgroupID
			txns[i].ConnSeq = key.ConnSeq
			txns[i].Tuple = st.tuple
			txns[i].IsTLS = evt.IsTLS || st.isTLS
		}
		r.stats.ParsedTxns += uint64(len(txns))
		return txns

	default:
		return nil
	}
}

// GC evicts connections idle longer than idleTimeoutNs and returns the evicted count.
func (r *Reassembler) GC(nowNs uint64, idleTimeoutNs uint64) int {
	if idleTimeoutNs == 0 {
		idleTimeoutNs = DefaultIdleTimeoutNs
	}
	evicted := 0
	for k, st := range r.conns {
		if nowNs >= st.lastTsNs && nowNs-st.lastTsNs >= idleTimeoutNs {
			delete(r.conns, k)
			evicted++
		}
	}
	return evicted
}

func (r *Reassembler) evictOne() {
	var oldestKey ConnKey
	var oldestTs uint64
	seen := 0
	for k, st := range r.conns {
		if seen == 0 || st.lastTsNs < oldestTs {
			oldestKey = k
			oldestTs = st.lastTsNs
		}
		seen++
		if seen >= evictSampleLimit {
			break
		}
	}
	if seen > 0 {
		delete(r.conns, oldestKey)
	}
}

func (r *Reassembler) getOrCreate(key ConnKey, evt ebpf.Event) *connState {
	if st, ok := r.conns[key]; ok {
		return st
	}
	if r.maxConns > 0 && len(r.conns) >= r.maxConns {
		r.evictOne()
	}
	st := &connState{
		tuple:    evt.Tuple,
		comm:     evt.Comm,
		cgroupID: evt.CgroupID,
		lastTsNs: evt.TsNs,
	}
	r.conns[key] = st
	return st
}
