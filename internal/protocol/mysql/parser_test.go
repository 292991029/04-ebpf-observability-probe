package mysql

import (
	"encoding/binary"
	"testing"

	"github.com/mini-pixie/ebpf-observability-probe/internal/ebpf"
	"github.com/mini-pixie/ebpf-observability-probe/internal/protocol"
)

func mysqlPkt(seq byte, payload []byte) []byte {
	n := len(payload)
	out := make([]byte, 4+n)
	out[0] = byte(n)
	out[1] = byte(n >> 8)
	out[2] = byte(n >> 16)
	out[3] = seq
	copy(out[4:], payload)
	return out
}

func TestNormalizeSQL(t *testing.T) {
	verb, fp := NormalizeSQL("SELECT * FROM orders WHERE user_id = 1001 AND status = 'PAID' AND id IN (1, 2, 3);")
	if verb != "SELECT" {
		t.Fatalf("verb = %q, want SELECT", verb)
	}
	want := "SELECT * FROM orders WHERE user_id = ? AND status = ? AND id IN (?)"
	if fp != want {
		t.Fatalf("fp = %q, want %q", fp, want)
	}
}

func TestParser_QueryResultSetAndSlowFlag(t *testing.T) {
	p := NewParser(50_000_000) // 50ms
	query := append([]byte{cmdQuery}, []byte("SELECT COUNT(*) FROM orders WHERE SLEEP(0.08) = 0")...)

	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, mysqlPkt(0, query), 10_000_000)

	var resp []byte
	resp = append(resp, mysqlPkt(1, []byte{0x01})...)                             // 1 column
	resp = append(resp, mysqlPkt(2, []byte{0x03, 'd', 'e', 'f'})...)            // column def
	resp = append(resp, mysqlPkt(3, []byte{0xFE, 0x00, 0x00, 0x02, 0x00})...)   // EOF
	resp = append(resp, mysqlPkt(4, []byte{0x01, '3'})...)                      // row
	resp = append(resp, mysqlPkt(5, []byte{0xFE, 0x00, 0x00, 0x02, 0x00})...)   // trailing EOF

	txns, err := p.Feed(protocol.DirRX, ebpf.RoleClient, resp, 90_000_000)
	if err != nil || len(txns) != 1 {
		t.Fatalf("expected 1 txn, got %d (err=%v)", len(txns), err)
	}
	tx := txns[0]
	if tx.Method != "SELECT" || tx.Endpoint != "SELECT COUNT(*) FROM orders WHERE SLEEP(?) = ?" {
		t.Fatalf("unexpected sql fields: %+v", tx)
	}
	if !tx.IsSlow || tx.IsError || tx.LatencyNs != 80_000_000 {
		t.Fatalf("expected slow non-error 80ms txn, got: %+v", tx)
	}
}

func TestParser_ErrPacket(t *testing.T) {
	p := NewParser(50_000_000)
	query := append([]byte{cmdQuery}, []byte("SELECT * FROM missing_tbl")...)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, mysqlPkt(0, query), 100)

	errPayload := []byte{0xFF, 0x7A, 0x04, '#', '4', '2', 'S', '0', '2'} // 0x047A = 1146
	txns, _ := p.Feed(protocol.DirRX, ebpf.RoleClient, mysqlPkt(1, errPayload), 500)
	if len(txns) != 1 || !txns[0].IsError || txns[0].StatusCode != 1146 {
		t.Fatalf("expected MySQL error 1146, got %+v", txns)
	}
}

func TestParser_PreparedStatementFlow(t *testing.T) {
	p := NewParser(50_000_000)

	// PREPARE
	prepReq := append([]byte{cmdStmtPrepare}, []byte("SELECT * FROM orders WHERE id = ?")...)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, mysqlPkt(0, prepReq), 100)

	prepResp := make([]byte, 12)
	prepResp[0] = 0x00 // OK
	binary.LittleEndian.PutUint32(prepResp[1:5], 7)
	_, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, mysqlPkt(1, prepResp), 200)

	// EXECUTE stmt_id = 7
	execReq := make([]byte, 5)
	execReq[0] = cmdStmtExecute
	binary.LittleEndian.PutUint32(execReq[1:5], 7)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, mysqlPkt(0, execReq), 1000)

	txns, _ := p.Feed(protocol.DirRX, ebpf.RoleClient, mysqlPkt(1, []byte{0x00, 0x00, 0x00}), 2000)
	if len(txns) != 1 || txns[0].Endpoint != "SELECT * FROM orders WHERE id = ?" || txns[0].LatencyNs != 1000 {
		t.Fatalf("unexpected prepared statement txn: %+v", txns)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(mysqlPkt(0, append([]byte{cmdQuery}, []byte("SELECT 1")...)), mysqlPkt(1, []byte{0x00, 0x00}))
	f.Add(mysqlPkt(0, append([]byte{cmdQuery}, []byte("BAD")...)), mysqlPkt(1, []byte{0xFF, 0x10, 0x04}))

	f.Fuzz(func(t *testing.T, req, resp []byte) {
		p := NewParser(50_000_000)
		_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, req, 10)
		_, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, resp, 20)
	})
}
