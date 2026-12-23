package redis

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/mini-pixie/ebpf-observability-probe/internal/ebpf"
	"github.com/mini-pixie/ebpf-observability-probe/internal/protocol"
)

const (
	MaxStreamBufBytes = 16 * 1024
	maxPendingCmds    = 128
)

var crlf = []byte("\r\n")

type pendingCmd struct {
	cmd      string
	endpoint string
	tsNs     uint64
}

// Parser is a streaming Redis RESP2/RESP3-basic parser supporting pipelining FIFO matching.
// Values (e.g. SET payloads) are intentionally never copied into Transaction fields.
type Parser struct {
	reqBuf    []byte
	respBuf   []byte
	pending   []pendingCmd
	overflows uint64
}

func NewParser() *Parser {
	return &Parser{}
}

func (p *Parser) Reset() {
	p.reqBuf = p.reqBuf[:0]
	p.respBuf = p.respBuf[:0]
	p.pending = p.pending[:0]
}

func (p *Parser) OverflowCount() uint64 {
	return p.overflows
}

func (p *Parser) Feed(dir protocol.Direction, role ebpf.ConnRole, data []byte, tsNs uint64) ([]protocol.Transaction, error) {
	return p.FeedChunk(dir, role, data, uint32(len(data)), tsNs)
}

func (p *Parser) FeedChunk(dir protocol.Direction, role ebpf.ConnRole, data []byte, origLen uint32, tsNs uint64) ([]protocol.Transaction, error) {
	if len(data) == 0 {
		return nil, nil
	}

	truncated := int(origLen) > len(data)
	isReq := (role == ebpf.RoleClient && dir == protocol.DirTX) ||
		(role != ebpf.RoleClient && dir == protocol.DirRX)

	if isReq {
		p.appendBounded(&p.reqBuf, data)
		p.parseCommands(tsNs, truncated)
		return nil, nil
	}

	p.appendBounded(&p.respBuf, data)
	return p.parseReplies(tsNs, truncated), nil
}

func (p *Parser) appendBounded(buf *[]byte, data []byte) {
	if len(*buf)+len(data) > MaxStreamBufBytes {
		*buf = (*buf)[:0]
		p.overflows++
	}
	*buf = append(*buf, data...)
}

func (p *Parser) parseCommands(tsNs uint64, truncated bool) {
	for len(p.reqBuf) > 0 {
		if p.reqBuf[0] == '*' {
			args, consumed, ok := parseRESPArray(p.reqBuf)
			if !ok {
				if truncated && len(args) >= 1 {
					// Large SET value was truncated by the kernel cap; still enqueue cmd+key and drop tail.
					p.enqueueCommand(args, tsNs)
					p.reqBuf = p.reqBuf[:0]
					return
				}
				// Resync past corrupt header if it does not look like a partial frame.
				if consumed > 0 {
					p.reqBuf = p.reqBuf[consumed:]
					continue
				}
				return
			}
			p.reqBuf = p.reqBuf[consumed:]
			if len(args) > 0 {
				p.enqueueCommand(args, tsNs)
			}
			continue
		}

		// Inline command (e.g. "PING\r\n").
		idx := bytes.Index(p.reqBuf, crlf)
		if idx < 0 {
			return
		}
		line := strings.TrimSpace(string(p.reqBuf[:idx]))
		p.reqBuf = p.reqBuf[idx+2:]
		if line != "" {
			p.enqueueCommand(strings.Fields(line), tsNs)
		}
	}
}

func (p *Parser) enqueueCommand(args []string, tsNs uint64) {
	cmd := strings.ToUpper(args[0])
	endpoint := cmd
	if len(args) > 1 && cmdTakesKey(cmd) {
		if key := SanitizeKey(args[1]); key != "" {
			endpoint = cmd + " " + key
		}
	}
	if len(p.pending) >= maxPendingCmds {
		p.pending = p.pending[1:]
	}
	p.pending = append(p.pending, pendingCmd{
		cmd:      cmd,
		endpoint: endpoint,
		tsNs:     tsNs,
	})
}

func cmdTakesKey(cmd string) bool {
	switch cmd {
	case "PING", "QUIT", "SELECT", "AUTH", "INFO", "CLIENT", "MULTI", "EXEC", "DISCARD":
		return false
	default:
		return true
	}
}

func (p *Parser) parseReplies(tsNs uint64, truncated bool) []protocol.Transaction {
	var txns []protocol.Transaction
	for len(p.respBuf) > 0 {
		isErr, consumed, ok := consumeRESPValue(p.respBuf)
		if !ok {
			if truncated && len(p.pending) > 0 && p.respBuf[0] == '$' {
				req := p.pending[0]
				p.pending = p.pending[1:]
				var latency uint64
				if tsNs >= req.tsNs {
					latency = tsNs - req.tsNs
				}
				txns = append(txns, protocol.Transaction{
					Protocol:    protocol.ProtoRedis,
					Method:      req.cmd,
					Endpoint:    req.endpoint,
					IsError:     false,
					LatencyNs:   latency,
					TimestampNs: tsNs,
				})
				p.respBuf = p.respBuf[:0]
				return txns
			}
			if consumed > 0 {
				p.respBuf = p.respBuf[consumed:]
				continue
			}
			return txns
		}
		p.respBuf = p.respBuf[consumed:]

		if len(p.pending) == 0 {
			continue
		}
		req := p.pending[0]
		p.pending = p.pending[1:]

		var latency uint64
		if tsNs >= req.tsNs {
			latency = tsNs - req.tsNs
		}
		txns = append(txns, protocol.Transaction{
			Protocol:    protocol.ProtoRedis,
			Method:      req.cmd,
			Endpoint:    req.endpoint,
			IsError:     isErr,
			LatencyNs:   latency,
			TimestampNs: tsNs,
		})
	}
	return txns
}

// parseRESPArray parses "*<N>\r\n$<len>\r\n<bytes>\r\n...".
// Returns (nil, 0, false) on incomplete frame, or (nil, skipBytes, false) on malformed input.
func parseRESPArray(buf []byte) ([]string, int, bool) {
	nl := bytes.Index(buf, crlf)
	if nl < 0 {
		return nil, 0, false
	}
	count, err := strconv.Atoi(string(buf[1:nl]))
	if err != nil || count < 0 || count > 1024 {
		return nil, nl + 2, false
	}

	pos := nl + 2
	args := make([]string, 0, count)
	for i := 0; i < count; i++ {
		if pos >= len(buf) {
			return nil, 0, false
		}
		if buf[pos] != '$' {
			return nil, pos + 1, false
		}
		lenEnd := bytes.Index(buf[pos:], crlf)
		if lenEnd < 0 {
			return nil, 0, false
		}
		strLen, err := strconv.Atoi(string(buf[pos+1 : pos+lenEnd]))
		if err != nil || strLen < 0 || strLen > MaxStreamBufBytes {
			return nil, pos + lenEnd + 2, false
		}
		dataStart := pos + lenEnd + 2
		dataEnd := dataStart + strLen
		if dataEnd+2 > len(buf) {
			return args, 0, false
		}
		// Only retain command name and first key argument; ignore large SET values.
		if i < 2 {
			args = append(args, string(buf[dataStart:dataEnd]))
		}
		pos = dataEnd + 2
	}
	return args, pos, true
}

// consumeRESPValue consumes one RESP2/RESP3-basic reply frame.
func consumeRESPValue(buf []byte) (isErr bool, consumed int, ok bool) {
	if len(buf) == 0 {
		return false, 0, false
	}
	nl := bytes.Index(buf, crlf)
	if nl < 0 {
		return false, 0, false
	}

	switch buf[0] {
	case '+', ':', '_', '#':
		return false, nl + 2, true
	case '-':
		return true, nl + 2, true
	case '$':
		length, err := strconv.Atoi(string(buf[1:nl]))
		if err != nil || length < -1 || length > MaxStreamBufBytes {
			return false, nl + 2, false
		}
		if length == -1 {
			return false, nl + 2, true
		}
		end := nl + 2 + length + 2
		if end > len(buf) {
			return false, 0, false
		}
		return false, end, true
	case '*':
		count, err := strconv.Atoi(string(buf[1:nl]))
		if err != nil || count < -1 || count > 1024 {
			return false, nl + 2, false
		}
		if count <= 0 {
			return false, nl + 2, true
		}
		pos := nl + 2
		for i := 0; i < count; i++ {
			_, n, elemOK := consumeRESPValue(buf[pos:])
			if !elemOK {
				if n > 0 {
					return false, pos + n, false
				}
				return false, 0, false
			}
			pos += n
		}
		return false, pos, true
	default:
		// Unknown leading byte: skip line to allow resync.
		return false, nl + 2, false
	}
}
