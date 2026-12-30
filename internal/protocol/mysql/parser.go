package mysql

import (
	"encoding/binary"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

const (
	MaxStreamBufBytes       = 16 * 1024
	DefaultSlowThresholdNs  = uint64(50_000_000) // 50ms
	maxPendingQueries       = 64
	maxPreparedStmts        = 256
	mysqlHeaderLen          = 4

	cmdQuit        = 0x01
	cmdQuery       = 0x03
	cmdPing        = 0x0e
	cmdStmtPrepare = 0x16
	cmdStmtExecute = 0x17
)

type respPhase uint8

const (
	phaseIdle respPhase = iota
	phaseAwaitFirstPacket
	phaseColumnDefs
	phasePostColDefs
	phaseRows
)

type pendingQuery struct {
	cmd         byte
	verb        string
	fingerprint string
	tsNs        uint64
}

// Parser implements a streaming MySQL Wire Protocol parser covering COM_QUERY,
// COM_STMT_PREPARE/EXECUTE (with param/column definition packets), COM_PING,
// OK/ERR packets, and both legacy EOF and MySQL 8.0 CLIENT_DEPRECATE_EOF ResultSets.
type Parser struct {
	reqBuf          []byte
	respBuf         []byte
	pending         []pendingQuery
	readyTxns       []protocol.Transaction
	stmtCache       map[uint32]pendingQuery
	phase           respPhase
	colsRemaining   int
	skipPrepareDefs int
	deprecateEOF    bool
	sawPostColEOF   bool
	postColEOFTs    uint64
	lastColCount    int
	slowThresholdNs uint64
	overflows       uint64
}

func NewParser(slowThresholdNs uint64) *Parser {
	if slowThresholdNs == 0 {
		slowThresholdNs = DefaultSlowThresholdNs
	}
	return &Parser{
		stmtCache:       make(map[uint32]pendingQuery),
		slowThresholdNs: slowThresholdNs,
	}
}

func (p *Parser) Reset() {
	p.reqBuf = p.reqBuf[:0]
	p.respBuf = p.respBuf[:0]
	p.pending = p.pending[:0]
	p.readyTxns = p.readyTxns[:0]
	p.phase = phaseIdle
	p.colsRemaining = 0
	p.skipPrepareDefs = 0
	p.sawPostColEOF = false
	p.postColEOFTs = 0
	p.lastColCount = 0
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
		p.parseRequests(tsNs, truncated)
		if len(p.readyTxns) == 0 {
			return nil, nil
		}
		out := make([]protocol.Transaction, len(p.readyTxns))
		copy(out, p.readyTxns)
		p.readyTxns = p.readyTxns[:0]
		return out, nil
	}

	p.appendBounded(&p.respBuf, data)
	txns := p.parseResponses(tsNs)
	// If the kernel truncated a large ResultSet before its trailing EOF/OK packet,
	// complete the pending query immediately instead of stalling until the next command.
	if truncated && (p.phase == phaseColumnDefs || p.phase == phasePostColDefs || p.phase == phaseRows) && len(p.pending) > 0 {
		q := p.pending[0]
		p.pending = p.pending[1:]
		txns = append(txns, p.buildTxn(q, 0, false, tsNs))
		p.respBuf = p.respBuf[:0]
		p.resetPhaseForNext()
	}
	return txns, nil
}

func (p *Parser) appendBounded(buf *[]byte, data []byte) {
	if len(*buf)+len(data) > MaxStreamBufBytes {
		*buf = (*buf)[:0]
		p.overflows++
	}
	*buf = append(*buf, data...)
}

func (p *Parser) flushPendingZeroRow() {
	// Complete a pending zero-row CLIENT_DEPRECATE_EOF ResultSet before processing
	// the next seq==0 command on the same connection.
	if p.phase == phaseRows && p.sawPostColEOF && len(p.pending) == 1 {
		p.deprecateEOF = true
		q := p.pending[0]
		p.pending = p.pending[1:]
		p.readyTxns = append(p.readyTxns, p.buildTxn(q, 0, false, p.postColEOFTs))
		p.sawPostColEOF = false
		p.postColEOFTs = 0
		p.phase = phaseIdle
	}
}

func (p *Parser) parseRequests(tsNs uint64, truncated bool) {
	for {
		pktLen, seq, payload, consumed, ok := readPacket(p.reqBuf)
		if !ok {
			// Recover partial COM_QUERY / COM_STMT_PREPARE truncated by kernel payload cap
			// before readPacket's >16KB header-skip branch discards the header.
			if truncated && len(p.reqBuf) >= mysqlHeaderLen+1 {
				hdrSeq := p.reqBuf[3]
				hdrCmd := p.reqBuf[mysqlHeaderLen]
				if hdrSeq == 0 && (hdrCmd == cmdQuery || hdrCmd == cmdStmtPrepare) {
					p.flushPendingZeroRow()
					if p.phase != phaseIdle && len(p.pending) == 0 {
						p.phase = phaseIdle
						p.colsRemaining = 0
						p.sawPostColEOF = false
					}
					p.skipPrepareDefs = 0
					verb, fp := NormalizeSQL(string(p.reqBuf[mysqlHeaderLen+1:]))
					p.enqueue(pendingQuery{cmd: hdrCmd, verb: verb, fingerprint: fp, tsNs: tsNs})
					p.reqBuf = p.reqBuf[:0]
					return
				}
			}
			if consumed > 0 {
				p.reqBuf = p.reqBuf[consumed:]
				continue
			}
			return
		}
		p.reqBuf = p.reqBuf[consumed:]
		if pktLen == 0 || seq != 0 || len(payload) == 0 {
			continue
		}

		p.flushPendingZeroRow()

		// If previous response was truncated mid-resultset, resync on new seq==0 command.
		if p.phase != phaseIdle && len(p.pending) == 0 {
			p.phase = phaseIdle
			p.colsRemaining = 0
			p.sawPostColEOF = false
		}
		p.skipPrepareDefs = 0

		cmd := payload[0]
		switch cmd {
		case cmdQuery:
			verb, fp := NormalizeSQL(string(payload[1:]))
			p.enqueue(pendingQuery{cmd: cmd, verb: verb, fingerprint: fp, tsNs: tsNs})
		case cmdStmtPrepare:
			verb, fp := NormalizeSQL(string(payload[1:]))
			p.enqueue(pendingQuery{cmd: cmd, verb: verb, fingerprint: fp, tsNs: tsNs})
		case cmdStmtExecute:
			if len(payload) >= 5 {
				stmtID := binary.LittleEndian.Uint32(payload[1:5])
				if tmpl, found := p.stmtCache[stmtID]; found {
					tmpl.cmd = cmd
					tmpl.tsNs = tsNs
					p.enqueue(tmpl)
				} else {
					p.enqueue(pendingQuery{cmd: cmd, verb: "EXECUTE", fingerprint: "STMT_EXECUTE ?", tsNs: tsNs})
				}
			}
		case cmdPing:
			p.enqueue(pendingQuery{cmd: cmd, verb: "PING", fingerprint: "COM_PING", tsNs: tsNs})
		case cmdQuit:
			p.Reset()
			return
		}
	}
}

func (p *Parser) enqueue(q pendingQuery) {
	if len(p.pending) >= maxPendingQueries {
		p.pending = p.pending[1:]
	}
	p.pending = append(p.pending, q)
	if p.phase == phaseIdle {
		p.phase = phaseAwaitFirstPacket
	}
}

func (p *Parser) parseResponses(tsNs uint64) []protocol.Transaction {
	var txns []protocol.Transaction
	for {
		pktLen, _, payload, consumed, ok := readPacket(p.respBuf)
		if !ok {
			if consumed > 0 {
				p.respBuf = p.respBuf[consumed:]
				continue
			}
			return txns
		}
		p.respBuf = p.respBuf[consumed:]
		if pktLen == 0 || len(payload) == 0 {
			continue
		}

		// Drain trailing param/column definition packets following COM_STMT_PREPARE_OK.
		if p.skipPrepareDefs > 0 {
			p.skipPrepareDefs--
			continue
		}

		if p.phase == phaseIdle && len(p.pending) == 0 {
			// Skip server Initial Handshake Greeting (0x0a), AuthSwitch (0xfe),
			// AuthMoreData (0x01), and Auth OK/ERR packets prior to any command.
			continue
		}

		marker := payload[0]
		switch p.phase {
		case phaseAwaitFirstPacket:
			if len(p.pending) == 0 {
				p.phase = phaseIdle
				continue
			}
			q := p.pending[0]
			switch marker {
			case 0x00: // OK Packet (or COM_STMT_PREPARE_OK)
				p.pending = p.pending[1:]
				if q.cmd == cmdStmtPrepare && len(payload) >= 5 {
					stmtID := binary.LittleEndian.Uint32(payload[1:5])
					if len(p.stmtCache) >= maxPreparedStmts {
						clear(p.stmtCache)
					}
					p.stmtCache[stmtID] = q
					if len(payload) >= 9 {
						numCols := int(binary.LittleEndian.Uint16(payload[5:7]))
						numParams := int(binary.LittleEndian.Uint16(payload[7:9]))
						p.skipPrepareDefs = numCols + numParams
					}
				}
				txns = append(txns, p.buildTxn(q, 0, false, tsNs))
				p.resetPhaseForNext()
			case 0xFF: // ERR Packet
				p.pending = p.pending[1:]
				errCode := 0
				if len(payload) >= 3 {
					errCode = int(binary.LittleEndian.Uint16(payload[1:3]))
				}
				txns = append(txns, p.buildTxn(q, errCode, true, tsNs))
				p.resetPhaseForNext()
			case 0xFE: // Legacy EOF in prepare response (skip if stray)
				if q.cmd == cmdStmtPrepare {
					continue
				}
				p.colsRemaining = 0
				p.lastColCount = 0
				p.phase = phasePostColDefs
			default:
				// Column count packet starts a ResultSet.
				p.colsRemaining = int(marker)
				p.lastColCount = p.colsRemaining
				if p.colsRemaining > 0 && p.colsRemaining <= 250 {
					p.phase = phaseColumnDefs
				} else {
					p.phase = phasePostColDefs
				}
			}

		case phaseColumnDefs:
			if marker == 0xFF {
				if len(p.pending) > 0 {
					q := p.pending[0]
					p.pending = p.pending[1:]
					errCode := 0
					if len(payload) >= 3 {
						errCode = int(binary.LittleEndian.Uint16(payload[1:3]))
					}
					txns = append(txns, p.buildTxn(q, errCode, true, tsNs))
				}
				p.resetPhaseForNext()
				continue
			}
			// Handle legacy unexpected early EOF if column count couldn't be determined.
			if marker == 0xFE && pktLen < 9 {
				p.colsRemaining = 0
				p.sawPostColEOF = true
				p.postColEOFTs = tsNs
				p.phase = phaseRows
				continue
			}
			p.colsRemaining--
			if p.colsRemaining <= 0 {
				p.phase = phasePostColDefs
			}

		case phasePostColDefs:
			if marker == 0xFF {
				if len(p.pending) > 0 {
					q := p.pending[0]
					p.pending = p.pending[1:]
					errCode := 0
					if len(payload) >= 3 {
						errCode = int(binary.LittleEndian.Uint16(payload[1:3]))
					}
					txns = append(txns, p.buildTxn(q, errCode, true, tsNs))
				}
				p.resetPhaseForNext()
				continue
			}
			if marker == 0xFE && pktLen < 9 {
				if p.deprecateEOF {
					// With CLIENT_DEPRECATE_EOF, a 0xFE packet right after column defs is the final OK for 0 rows.
					if len(p.pending) > 0 {
						q := p.pending[0]
						p.pending = p.pending[1:]
						txns = append(txns, p.buildTxn(q, 0, false, tsNs))
					}
					p.resetPhaseForNext()
				} else {
					// Ambiguous until either a row + second EOF (legacy) or a new command (deprecateEOF 0-row) arrives.
					p.sawPostColEOF = true
					p.postColEOFTs = tsNs
					p.phase = phaseRows
				}
				continue
			}
			// Data row immediately followed column definitions -> server uses CLIENT_DEPRECATE_EOF.
			p.deprecateEOF = true
			p.sawPostColEOF = false
			p.phase = phaseRows

		case phaseRows:
			if marker == 0xFF {
				if len(p.pending) > 0 {
					q := p.pending[0]
					p.pending = p.pending[1:]
					errCode := 0
					if len(payload) >= 3 {
						errCode = int(binary.LittleEndian.Uint16(payload[1:3]))
					}
					txns = append(txns, p.buildTxn(q, errCode, true, tsNs))
				}
				p.resetPhaseForNext()
				continue
			}
			// ResultSet rows terminate on EOF (0xFE), never on binary rows starting with 0x00.
			isTerminator := marker == 0xFE && (pktLen < 9 || (p.deprecateEOF && pktLen <= 16))
			if isTerminator {
				if len(p.pending) > 0 {
					q := p.pending[0]
					p.pending = p.pending[1:]
					txns = append(txns, p.buildTxn(q, 0, false, tsNs))
				}
				p.resetPhaseForNext()
				continue
			}
			p.sawPostColEOF = false

		default:
			if len(p.pending) > 0 {
				p.phase = phaseAwaitFirstPacket
			}
		}
	}
}

func (p *Parser) resetPhaseForNext() {
	p.colsRemaining = 0
	p.sawPostColEOF = false
	p.postColEOFTs = 0
	p.lastColCount = 0
	if len(p.pending) > 0 {
		p.phase = phaseAwaitFirstPacket
	} else {
		p.phase = phaseIdle
	}
}

func (p *Parser) buildTxn(q pendingQuery, errCode int, isErr bool, tsNs uint64) protocol.Transaction {
	var latency uint64
	if tsNs >= q.tsNs {
		latency = tsNs - q.tsNs
	}
	return protocol.Transaction{
		Protocol:    protocol.ProtoMySQL,
		Method:      q.verb,
		Endpoint:    q.fingerprint,
		StatusCode:  errCode,
		IsError:     isErr,
		IsSlow:      latency >= p.slowThresholdNs,
		LatencyNs:   latency,
		TimestampNs: tsNs,
	}
}

func readPacket(buf []byte) (pktLen int, seq byte, payload []byte, consumed int, ok bool) {
	if len(buf) < mysqlHeaderLen {
		return 0, 0, nil, 0, false
	}
	pktLen = int(buf[0]) | int(buf[1])<<8 | int(buf[2])<<16
	seq = buf[3]
	if pktLen > MaxStreamBufBytes {
		// Drop header to resync after huge/truncated packet.
		return 0, 0, nil, mysqlHeaderLen, false
	}
	total := mysqlHeaderLen + pktLen
	if len(buf) < total {
		return 0, 0, nil, 0, false
	}
	return pktLen, seq, buf[mysqlHeaderLen:total], total, true
}
