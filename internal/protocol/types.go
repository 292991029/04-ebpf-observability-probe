package protocol

import "github.com/292991029/04-ebpf-observability-probe/internal/ebpf"

type Protocol uint8

const (
	ProtoUnknown Protocol = iota
	ProtoHTTP1
	ProtoRedis
	ProtoMySQL
)

func (p Protocol) String() string {
	switch p {
	case ProtoHTTP1:
		return "HTTP"
	case ProtoRedis:
		return "REDIS"
	case ProtoMySQL:
		return "MYSQL"
	default:
		return "UNKNOWN"
	}
}

type Direction uint8

const (
	DirTX Direction = iota
	DirRX
)

// Transaction represents a single correlated L7 request/response pair.
type Transaction struct {
	Protocol    Protocol
	Comm        string
	Tgid        uint32
	CgroupID    uint64
	ConnSeq     uint64
	Tuple       ebpf.SockTuple
	Method      string
	Endpoint    string
	RawTarget   string
	Host        string
	StatusCode  int
	IsError     bool
	IsSlow      bool
	IsTLS       bool
	LatencyNs   uint64
	TimestampNs uint64
}

// Parser consumes raw directional byte chunks for a single connection stream.
type Parser interface {
	Feed(dir Direction, role ebpf.ConnRole, data []byte, tsNs uint64) ([]Transaction, error)
	Reset()
}

// OverflowReporter is optionally implemented by parsers that track ring/buffer drops.
type OverflowReporter interface {
	OverflowCount() uint64
}

// TruncationAwareParser is optionally implemented by parsers that can account for
// kernel payload truncation (origLen > len(data)) without losing stream framing.
type TruncationAwareParser interface {
	FeedChunk(dir Direction, role ebpf.ConnRole, data []byte, origLen uint32, tsNs uint64) ([]Transaction, error)
}
