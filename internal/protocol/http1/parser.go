package http1

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

const (
	MaxStreamBufBytes = 16 * 1024
	maxPendingReqs    = 64
	chunkTailKeep     = 16
)

var (
	headerEndSep   = []byte("\r\n\r\n")
	chunkedEndMark = []byte("0\r\n\r\n")
	crlfBytes      = []byte("\r\n")
)

type pendingReq struct {
	method    string
	rawTarget string
	endpoint  string
	host      string
	tsNs      uint64
}

// Parser is a streaming HTTP/1.1 parser supporting Keep-Alive FIFO correlation,
// fragmented headers/bodies, Content-Length, and chunked transfer encoding.
type Parser struct {
	reqBuf     []byte
	respBuf    []byte
	pending    []pendingReq
	skipReq    int
	skipResp   int
	chunkedReq bool
	chunkedRes bool
	Overflows  uint64
}

func NewParser() *Parser {
	return &Parser{}
}

func (p *Parser) Reset() {
	p.reqBuf = p.reqBuf[:0]
	p.respBuf = p.respBuf[:0]
	p.pending = p.pending[:0]
	p.skipReq = 0
	p.skipResp = 0
	p.chunkedReq = false
	p.chunkedRes = false
}

func (p *Parser) Feed(dir protocol.Direction, role ebpf.ConnRole, data []byte, tsNs uint64) ([]protocol.Transaction, error) {
	return p.FeedChunk(dir, role, data, uint32(len(data)), tsNs)
}

func (p *Parser) FeedChunk(dir protocol.Direction, role ebpf.ConnRole, data []byte, origLen uint32, tsNs uint64) ([]protocol.Transaction, error) {
	if len(data) == 0 {
		return nil, nil
	}

	dropped := 0
	if int(origLen) > len(data) {
		dropped = int(origLen) - len(data)
	}

	isReq := isRequestDirection(dir, role)
	if isReq {
		p.appendBounded(&p.reqBuf, data, &p.skipReq, &p.chunkedReq)
		p.parseRequests(tsNs)
		if dropped > 0 {
			if p.skipReq > 0 {
				p.skipReq -= dropped
				if p.skipReq < 0 {
					p.skipReq = 0
				}
			}
			if p.chunkedReq {
				p.chunkedReq = false
				p.reqBuf = p.reqBuf[:0]
			} else if len(p.reqBuf) > 0 && bytes.Index(p.reqBuf, headerEndSep) < 0 {
				// Incomplete header > kernel payload cap; drop fragment to resync.
				p.reqBuf = p.reqBuf[:0]
			}
		}
		return nil, nil
	}

	p.appendBounded(&p.respBuf, data, &p.skipResp, &p.chunkedRes)
	txns := p.parseResponses(tsNs)
	if dropped > 0 {
		if p.skipResp > 0 {
			p.skipResp -= dropped
			if p.skipResp < 0 {
				p.skipResp = 0
			}
		}
		if p.chunkedRes {
			// Terminator chunk may have been dropped by kernel payload cap.
			p.chunkedRes = false
			p.respBuf = p.respBuf[:0]
		} else if len(p.respBuf) > 0 && bytes.Index(p.respBuf, headerEndSep) < 0 {
			p.respBuf = p.respBuf[:0]
		}
	}
	return txns, nil
}

func isRequestDirection(dir protocol.Direction, role ebpf.ConnRole) bool {
	if role == ebpf.RoleClient {
		return dir == protocol.DirTX
	}
	// Server role (and unknown fallback after sniff) receives requests on RX.
	return dir == protocol.DirRX
}

func (p *Parser) appendBounded(buf *[]byte, data []byte, skip *int, chunked *bool) {
	if len(*buf)+len(data) > MaxStreamBufBytes {
		*buf = (*buf)[:0]
		*skip = 0
		if chunked != nil {
			*chunked = false
		}
		p.Overflows++
	}
	*buf = append(*buf, data...)
}

func (p *Parser) parseRequests(tsNs uint64) {
	for {
		if p.chunkedReq {
			if idx := bytes.Index(p.reqBuf, chunkedEndMark); idx >= 0 {
				p.reqBuf = p.reqBuf[idx+len(chunkedEndMark):]
				p.chunkedReq = false
			} else if idx := findNextHTTPRequest(p.reqBuf); idx >= 0 {
				p.reqBuf = p.reqBuf[idx:]
				p.chunkedReq = false
			} else {
				trimKeepTail(&p.reqBuf, chunkTailKeep)
				return
			}
		}

		if p.skipReq > 0 {
			// If a new HTTP request line starts early (kernel payload truncation), resync.
			if idx := findNextHTTPRequest(p.reqBuf); idx >= 0 && idx < p.skipReq {
				p.reqBuf = p.reqBuf[idx:]
				p.skipReq = 0
			} else if len(p.reqBuf) >= p.skipReq {
				p.reqBuf = p.reqBuf[p.skipReq:]
				p.skipReq = 0
			} else {
				p.skipReq -= len(p.reqBuf)
				p.reqBuf = p.reqBuf[:0]
				return
			}
		}

		hdrEnd := bytes.Index(p.reqBuf, headerEndSep)
		if hdrEnd < 0 {
			return
		}

		rawHdr := p.reqBuf[:hdrEnd]
		req, contentLen, isChunked, ok := parseRequestHeader(rawHdr, tsNs)
		p.reqBuf = p.reqBuf[hdrEnd+len(headerEndSep):]
		if !ok {
			continue
		}

		if len(p.pending) >= maxPendingReqs {
			p.pending = p.pending[1:]
		}
		p.pending = append(p.pending, req)
		if isChunked {
			p.chunkedReq = true
			p.skipReq = 0
		} else {
			p.skipReq = contentLen
		}
	}
}

func (p *Parser) parseResponses(tsNs uint64) []protocol.Transaction {
	var txns []protocol.Transaction

	for {
		if p.chunkedRes {
			if idx := bytes.Index(p.respBuf, chunkedEndMark); idx >= 0 {
				p.respBuf = p.respBuf[idx+len(chunkedEndMark):]
				p.chunkedRes = false
			} else if idx := bytes.Index(p.respBuf, []byte("HTTP/1.")); idx >= 0 {
				// Resync if previous chunked terminator was truncated by kernel cap.
				p.respBuf = p.respBuf[idx:]
				p.chunkedRes = false
			} else {
				trimKeepTail(&p.respBuf, chunkTailKeep)
				return txns
			}
		}

		if p.skipResp > 0 {
			if idx := bytes.Index(p.respBuf, []byte("HTTP/1.")); idx >= 0 && idx < p.skipResp {
				p.respBuf = p.respBuf[idx:]
				p.skipResp = 0
			} else if len(p.respBuf) >= p.skipResp {
				p.respBuf = p.respBuf[p.skipResp:]
				p.skipResp = 0
			} else {
				p.skipResp -= len(p.respBuf)
				p.respBuf = p.respBuf[:0]
				return txns
			}
		}

		hdrEnd := bytes.Index(p.respBuf, headerEndSep)
		if hdrEnd < 0 {
			return txns
		}

		rawHdr := p.respBuf[:hdrEnd]
		statusCode, contentLen, isChunked, ok := parseResponseHeader(rawHdr)
		p.respBuf = p.respBuf[hdrEnd+len(headerEndSep):]
		if !ok {
			continue
		}

		// Interim 1xx responses (e.g., 100 Continue, 103 Early Hints) have no body
		// and must not pop the pending request awaiting its final response.
		if statusCode >= 100 && statusCode < 200 {
			continue
		}

		noBody := statusCode == 204 || statusCode == 304
		if len(p.pending) > 0 {
			req := p.pending[0]
			p.pending = p.pending[1:]
			if req.method == "HEAD" {
				noBody = true
			}

			var latency uint64
			if tsNs >= req.tsNs {
				latency = tsNs - req.tsNs
			}

			txns = append(txns, protocol.Transaction{
				Protocol:    protocol.ProtoHTTP1,
				Method:      req.method,
				Endpoint:    req.endpoint,
				RawTarget:   req.rawTarget,
				Host:        req.host,
				StatusCode:  statusCode,
				IsError:     statusCode >= 500,
				LatencyNs:   latency,
				TimestampNs: tsNs,
			})
		}

		if noBody {
			p.chunkedRes = false
			p.skipResp = 0
		} else if isChunked {
			p.chunkedRes = true
			p.skipResp = 0
		} else {
			p.skipResp = contentLen
		}
	}
}

func trimKeepTail(buf *[]byte, keep int) {
	if len(*buf) <= keep {
		return
	}
	n := copy((*buf)[:keep], (*buf)[len(*buf)-keep:])
	*buf = (*buf)[:n]
}

func parseRequestHeader(raw []byte, tsNs uint64) (pendingReq, int, bool, bool) {
	lines := bytes.Split(raw, crlfBytes)
	if len(lines) == 0 {
		return pendingReq{}, 0, false, false
	}

	reqLine := strings.TrimSpace(string(lines[0]))
	fields := strings.SplitN(reqLine, " ", 3)
	if len(fields) < 3 || !strings.HasPrefix(fields[2], "HTTP/1.") {
		return pendingReq{}, 0, false, false
	}

	rawTarget := fields[1]
	if idx := strings.IndexAny(rawTarget, "?#"); idx >= 0 {
		rawTarget = rawTarget[:idx]
	}

	req := pendingReq{
		method:    strings.ToUpper(fields[0]),
		rawTarget: rawTarget,
		endpoint:  NormalizePath(fields[1]),
		tsNs:      tsNs,
	}

	contentLen := 0
	isChunked := false
	for _, line := range lines[1:] {
		k, v, found := strings.Cut(string(line), ":")
		if !found {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "host":
			req.host = val
		case "content-length":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				contentLen = n
			}
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(val), "chunked") {
				isChunked = true
			}
		}
	}

	return req, contentLen, isChunked, true
}

func parseResponseHeader(raw []byte) (statusCode int, contentLen int, isChunked bool, ok bool) {
	lines := bytes.Split(raw, crlfBytes)
	if len(lines) == 0 {
		return 0, 0, false, false
	}

	statusLine := strings.TrimSpace(string(lines[0]))
	fields := strings.SplitN(statusLine, " ", 3)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/1.") {
		return 0, 0, false, false
	}

	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 100 || code > 599 {
		return 0, 0, false, false
	}

	for _, line := range lines[1:] {
		k, v, found := strings.Cut(string(line), ":")
		if !found {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		switch key {
		case "content-length":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				contentLen = n
			}
		case "transfer-encoding":
			if strings.Contains(val, "chunked") {
				isChunked = true
			}
		}
	}

	return code, contentLen, isChunked, true
}

func findNextHTTPRequest(buf []byte) int {
	methods := [][]byte{
		[]byte("GET "),
		[]byte("POST "),
		[]byte("PUT "),
		[]byte("DELETE "),
		[]byte("PATCH "),
		[]byte("HEAD "),
		[]byte("OPTIONS "),
	}
	best := -1
	for _, m := range methods {
		if idx := bytes.Index(buf, m); idx >= 0 && (best < 0 || idx < best) {
			best = idx
		}
	}
	return best
}
