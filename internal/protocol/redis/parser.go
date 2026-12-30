package redis

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

const (
	MaxStreamBufBytes = 16 * 1024
	maxPendingCmds    = 128
	maxRESPDepth      = 8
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
	reqBuf        []byte
	respBuf       []byte
	pending       []pendingCmd
	skipReq       int
	skipReqElems  int
	skipResp      int
	skipRespElems int
	overflows     uint64
}

func NewParser() *Parser {
	return &Parser{}
}

func (p *Parser) Reset() {
	p.reqBuf = p.reqBuf[:0]
	p.respBuf = p.respBuf[:0]
	p.pending = p.pending[:0]
	p.skipReq = 0
	p.skipReqElems = 0
	p.skipResp = 0
	p.skipRespElems = 0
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

	wireLen := len(data)
	if int(origLen) > wireLen {
		wireLen = int(origLen)
	}
	truncated := wireLen > len(data)
	dropped := wireLen - len(data)
	isReq := (role == ebpf.RoleClient && dir == protocol.DirTX) ||
		(role != ebpf.RoleClient && dir == protocol.DirRX)

	if isReq {
		if p.skipReq > 0 {
			if wireLen <= p.skipReq {
				p.skipReq -= wireLen
				return nil, nil
			}
			if p.skipReq >= len(data) {
				p.skipReq = 0
				p.skipReqElems = 0
				p.reqBuf = p.reqBuf[:0]
				return nil, nil
			}
			data = data[p.skipReq:]
			wireLen -= p.skipReq
			p.skipReq = 0
			truncated = wireLen > len(data)
			dropped = wireLen - len(data)
		}
		p.appendBounded(&p.reqBuf, data)
		p.parseCommands(tsNs, truncated, dropped)
		return nil, nil
	}

	if p.skipResp > 0 {
		if wireLen <= p.skipResp {
			p.skipResp -= wireLen
			return nil, nil
		}
		if p.skipResp >= len(data) {
			p.skipResp = 0
			p.skipRespElems = 0
			p.respBuf = p.respBuf[:0]
			return nil, nil
		}
		data = data[p.skipResp:]
		wireLen -= p.skipResp
		p.skipResp = 0
		truncated = wireLen > len(data)
		dropped = wireLen - len(data)
	}
	p.appendBounded(&p.respBuf, data)
	return p.parseReplies(tsNs, truncated, dropped), nil
}

func (p *Parser) appendBounded(buf *[]byte, data []byte) {
	if len(*buf)+len(data) > MaxStreamBufBytes {
		*buf = (*buf)[:0]
		p.overflows++
	}
	*buf = append(*buf, data...)
}

func applySkipDrain(buf *[]byte, skipPtr, elemsPtr *int, consumed, skipBytes, remElems, dropped int) bool {
	*buf = (*buf)[consumed:]
	if len(*buf) >= skipBytes {
		*buf = (*buf)[skipBytes:]
		*skipPtr = 0
		*elemsPtr = remElems
		return true
	}
	rem := skipBytes - len(*buf)
	*buf = (*buf)[:0]
	if dropped > 0 {
		if rem > dropped {
			*skipPtr = rem - dropped
			*elemsPtr = remElems
		} else if rem == dropped {
			*skipPtr = 0
			*elemsPtr = remElems
		} else {
			*skipPtr = 0
			*elemsPtr = 0
		}
	} else {
		*skipPtr = rem
		*elemsPtr = remElems
	}
	return false
}

func (p *Parser) parseCommands(tsNs uint64, truncated bool, dropped int) {
	for len(p.reqBuf) > 0 {
		if p.skipReq > 0 {
			if len(p.reqBuf) <= p.skipReq {
				p.skipReq -= len(p.reqBuf)
				p.reqBuf = p.reqBuf[:0]
				return
			}
			p.reqBuf = p.reqBuf[p.skipReq:]
			p.skipReq = 0
		}
		if p.skipReqElems > 0 {
			if p.reqBuf[0] != '$' {
				p.skipReqElems = 0
				continue
			}
			n, skip, ok := consumeBulkElementWithSkip(p.reqBuf)
			if ok {
				p.reqBuf = p.reqBuf[n:]
				p.skipReqElems--
				continue
			}
			if skip > 0 {
				if applySkipDrain(&p.reqBuf, &p.skipReq, &p.skipReqElems, n, skip, p.skipReqElems-1, dropped) {
					continue
				}
				return
			}
			if n > 0 {
				p.reqBuf = p.reqBuf[n:]
				p.skipReqElems = 0
				continue
			}
			return
		}
		if p.reqBuf[0] == '*' {
			args, consumed, skipBytes, remElems, ok := parseRESPArrayWithSkip(p.reqBuf)
			if !ok {
				if skipBytes > 0 {
					if len(args) >= 1 {
						p.enqueueCommand(args, tsNs)
					}
					if applySkipDrain(&p.reqBuf, &p.skipReq, &p.skipReqElems, consumed, skipBytes, remElems, dropped) {
						continue
					}
					return
				}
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
	case "PING", "QUIT", "SELECT", "AUTH", "INFO", "CLIENT", "MULTI", "EXEC", "DISCARD",
		"EVAL", "EVALSHA", "EVAL_RO", "EVALSHA_RO", "CONFIG", "ACL", "SCRIPT", "FUNCTION",
		"FCALL", "HELLO", "MODULE", "SLAVEOF", "REPLICAOF", "MIGRATE", "RESTORE":
		return false
	default:
		return true
	}
}

func (p *Parser) parseReplies(tsNs uint64, truncated bool, dropped int) []protocol.Transaction {
	var txns []protocol.Transaction
	for len(p.respBuf) > 0 {
		if p.skipResp > 0 {
			if len(p.respBuf) <= p.skipResp {
				p.skipResp -= len(p.respBuf)
				p.respBuf = p.respBuf[:0]
				return txns
			}
			p.respBuf = p.respBuf[p.skipResp:]
			p.skipResp = 0
		}
		if p.skipRespElems > 0 {
			_, _, n, skip, childRem, ok := consumeRESPValueWithSkip(p.respBuf, 0)
			if ok {
				p.respBuf = p.respBuf[n:]
				p.skipRespElems--
				continue
			}
			if skip > 0 {
				if applySkipDrain(&p.respBuf, &p.skipResp, &p.skipRespElems, n, skip, p.skipRespElems-1+childRem, dropped) {
					continue
				}
				return txns
			}
			if n > 0 {
				p.respBuf = p.respBuf[n:]
				p.skipRespElems = 0
				continue
			}
			return txns
		}
		isErr, isPush, consumed, skipBytes, remElems, ok := consumeRESPValueWithSkip(p.respBuf, 0)
		if !ok {
			if skipBytes > 0 {
				if !isPush && len(p.pending) > 0 {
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
				if applySkipDrain(&p.respBuf, &p.skipResp, &p.skipRespElems, consumed, skipBytes, remElems, dropped) {
					continue
				}
				return txns
			}
			if truncated && len(p.pending) > 0 && (p.respBuf[0] == '$' || p.respBuf[0] == '=' || p.respBuf[0] == '!') {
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
					IsError:     p.respBuf[0] == '!',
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

		// RESP3 push frames (>) are unsolicited server notifications and must not pop pending FIFO.
		if isPush {
			continue
		}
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

func consumeBulkElementWithSkip(buf []byte) (consumed int, skipBytes int, ok bool) {
	if len(buf) == 0 {
		return 0, 0, false
	}
	if buf[0] != '$' {
		return 1, 0, false
	}
	lenEnd := bytes.Index(buf, crlf)
	if lenEnd < 0 {
		return 0, 0, false
	}
	strLen, err := strconv.Atoi(string(buf[1:lenEnd]))
	if err != nil || strLen < 0 {
		return lenEnd + 2, 0, false
	}
	if strLen > MaxStreamBufBytes {
		return lenEnd + 2, strLen + 2, false
	}
	end := lenEnd + 2 + strLen + 2
	if end > len(buf) {
		return 0, 0, false
	}
	return end, 0, true
}

// parseRESPArrayWithSkip parses "*<N>\r\n$<len>\r\n<bytes>\r\n..." and reports
// skipBytes plus remaining trailing elements when a bulk value exceeds MaxStreamBufBytes.
func parseRESPArrayWithSkip(buf []byte) ([]string, int, int, int, bool) {
	nl := bytes.Index(buf, crlf)
	if nl < 0 {
		return nil, 0, 0, 0, false
	}
	count, err := strconv.Atoi(string(buf[1:nl]))
	if err != nil || count < 0 || count > 1024 {
		return nil, nl + 2, 0, 0, false
	}

	pos := nl + 2
	args := make([]string, 0, min(count, 2))
	for i := 0; i < count; i++ {
		if pos >= len(buf) {
			return args, 0, 0, 0, false
		}
		if buf[pos] != '$' {
			return args, pos + 1, 0, 0, false
		}
		lenEnd := bytes.Index(buf[pos:], crlf)
		if lenEnd < 0 {
			return args, 0, 0, 0, false
		}
		strLen, err := strconv.Atoi(string(buf[pos+1 : pos+lenEnd]))
		if err != nil || strLen < 0 {
			return args, pos + lenEnd + 2, 0, 0, false
		}
		if strLen > MaxStreamBufBytes {
			return args, pos + lenEnd + 2, strLen + 2, count - 1 - i, false
		}
		dataStart := pos + lenEnd + 2
		dataEnd := dataStart + strLen
		if dataEnd+2 > len(buf) {
			return args, 0, 0, 0, false
		}
		// Only retain command name and first key argument; ignore large SET values.
		if i < 2 {
			args = append(args, string(buf[dataStart:dataEnd]))
		}
		pos = dataEnd + 2
	}
	return args, pos, 0, 0, true
}

// consumeRESPValueWithSkip consumes one RESP2/RESP3 reply frame.
func consumeRESPValueWithSkip(buf []byte, depth int) (isErr bool, isPush bool, consumed int, skipBytes int, remElems int, ok bool) {
	if len(buf) == 0 {
		return false, false, 0, 0, 0, false
	}
	nl := bytes.Index(buf, crlf)
	if nl < 0 {
		return false, false, 0, 0, 0, false
	}
	if depth > maxRESPDepth {
		// Advance past line header instead of stalling respBuf until overflow.
		return false, false, nl + 2, 0, 0, false
	}

	switch buf[0] {
	case '+', ':', '_', '#', ',', '(':
		return false, false, nl + 2, 0, 0, true
	case '-':
		return true, false, nl + 2, 0, 0, true
	case '$', '=', '!':
		errFrame := buf[0] == '!'
		length, err := strconv.Atoi(string(buf[1:nl]))
		if err != nil || length < -1 {
			return errFrame, false, nl + 2, 0, 0, false
		}
		if length == -1 {
			return errFrame, false, nl + 2, 0, 0, true
		}
		if length > MaxStreamBufBytes {
			return errFrame, false, nl + 2, length + 2, 0, false
		}
		end := nl + 2 + length + 2
		if end > len(buf) {
			return errFrame, false, 0, 0, 0, false
		}
		return errFrame, false, end, 0, 0, true
	case '*', '~', '>', '%', '|':
		framePush := buf[0] == '>'
		count, err := strconv.Atoi(string(buf[1:nl]))
		maxCount := 1024
		elems := count
		if buf[0] == '%' || buf[0] == '|' {
			maxCount = 512
			elems = count * 2
		}
		if err != nil || count < -1 || count > maxCount {
			return false, framePush, nl + 2, 0, 0, false
		}
		if count <= 0 && buf[0] != '|' {
			return false, framePush, nl + 2, 0, 0, true
		}
		pos := nl + 2
		for i := 0; i < elems; i++ {
			_, _, n, skip, childRem, elemOK := consumeRESPValueWithSkip(buf[pos:], depth+1)
			if !elemOK {
				if skip > 0 {
					tailElems := (elems - 1 - i) + childRem
					if buf[0] == '|' {
						tailElems++
					}
					return false, framePush, pos + n, skip, tailElems, false
				}
				if n > 0 {
					return false, framePush, pos + n, 0, 0, false
				}
				return false, false, 0, 0, 0, false
			}
			pos += n
		}
		if buf[0] == '|' {
			valErr, valPush, n, skip, childRem, valOK := consumeRESPValueWithSkip(buf[pos:], depth+1)
			if !valOK {
				if skip > 0 {
					return valErr, valPush, pos + n, skip, childRem, false
				}
				if n > 0 {
					return valErr, valPush, pos + n, 0, 0, false
				}
				return false, false, 0, 0, 0, false
			}
			return valErr, valPush, pos + n, 0, 0, true
		}
		return false, framePush, pos, 0, 0, true
	default:
		// Unknown leading byte: skip line to allow resync.
		return false, false, nl + 2, 0, 0, false
	}
}
