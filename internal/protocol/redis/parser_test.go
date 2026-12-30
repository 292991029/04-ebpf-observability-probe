package redis

import (
	"strings"
	"testing"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

func TestSanitizeKey(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"user:10086:profile", "user:*"},
		{"session:abc:token", "session:*"},
		{":leading", "*"},
		{"123456", "*"},
		{"0123456789abcdef0123", "*"},
		{"user_10086", "*"},
		{"alice@example.com", "*"},
		{"session-abcdef-token-long", "*"},
		{"global_counter", "global_counter"},
	}
	for _, tc := range tests {
		if got := SanitizeKey(tc.in); got != tc.want {
			t.Fatalf("SanitizeKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParser_SetGetSecretRedactionAndError(t *testing.T) {
	p := NewParser()
	secret := "super-secret-value-999"

	setCmd := "*3\r\n$3\r\nSET\r\n$18\r\nuser:10086:profile\r\n$22\r\n" + secret + "\r\n"
	getCmd := "*2\r\n$3\r\nGET\r\n$18\r\nuser:10086:profile\r\n"

	// Pipeline both commands on client TX.
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte(setCmd[:14]), 100)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte(setCmd[14:]+getCmd), 120)

	// Replies: +OK and -ERR wrong type.
	txns, err := p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("+OK\r\n-ERR syntax error\r\n"), 500)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(txns) != 2 {
		t.Fatalf("expected 2 pipelined txns, got %d (%+v)", len(txns), txns)
	}

	if txns[0].Method != "SET" || txns[0].Endpoint != "SET user:*" || txns[0].IsError {
		t.Fatalf("unexpected SET txn: %+v", txns[0])
	}
	if strings.Contains(txns[0].Endpoint, secret) || strings.Contains(txns[0].RawTarget, secret) {
		t.Fatalf("secret value leaked into txn: %+v", txns[0])
	}

	if txns[1].Method != "GET" || txns[1].Endpoint != "GET user:*" || !txns[1].IsError || txns[1].LatencyNs != 380 {
		t.Fatalf("unexpected GET error txn: %+v", txns[1])
	}
}

func TestParser_InlinePingAndBulkArrayReplies(t *testing.T) {
	p := NewParser()
	_, _ = p.Feed(protocol.DirRX, ebpf.RoleServer, []byte("PING\r\n"), 1000)
	_, _ = p.Feed(protocol.DirRX, ebpf.RoleServer, []byte("*2\r\n$7\r\nHGETALL\r\n$8\r\ncart:42a\r\n"), 1100)

	txns, _ := p.Feed(protocol.DirTX, ebpf.RoleServer, []byte("+PONG\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n"), 1500)
	if len(txns) != 2 {
		t.Fatalf("expected 2 txns, got %d (%+v)", len(txns), txns)
	}
	if txns[0].Endpoint != "PING" || txns[0].IsError {
		t.Fatalf("unexpected PING txn: %+v", txns[0])
	}
	if txns[1].Endpoint != "HGETALL cart:*" || txns[1].IsError {
		t.Fatalf("unexpected HGETALL txn: %+v", txns[1])
	}
}

func TestParser_OrigLenTruncatedSetAndBulkReply(t *testing.T) {
	p := NewParser()
	// Truncated large SET command (cmd + key visible, value truncated).
	partialSet := []byte("*3\r\n$3\r\nSET\r\n$10\r\nuser:99:ok\r\n$4096\r\nabcd")
	_, _ = p.FeedChunk(protocol.DirTX, ebpf.RoleClient, partialSet, 4128, 100)

	// Reply OK completes the SET.
	txns, _ := p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("+OK\r\n"), 200)
	if len(txns) != 1 || txns[0].Endpoint != "SET user:*" {
		t.Fatalf("expected SET user:* despite value truncation, got %+v", txns)
	}

	// Truncated large GET bulk reply.
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("*2\r\n$3\r\nGET\r\n$10\r\nuser:99:ok\r\n"), 300)
	txns, _ = p.FeedChunk(protocol.DirRX, ebpf.RoleClient, []byte("$4096\r\npartial"), 4104, 600)
	if len(txns) != 1 || txns[0].Endpoint != "GET user:*" || txns[0].LatencyNs != 300 {
		t.Fatalf("expected GET user:* completed on truncated bulk reply, got %+v", txns)
	}
}

func TestParser_RESP3SensitiveCmdsAndOversizedDrain(t *testing.T) {
	p := NewParser()

	// EVAL / CONFIG / ACL must never leak script source or credentials into Endpoint.
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("*3\r\n$4\r\nEVAL\r\n$15\r\nreturn secret()\r\n$1\r\n0\r\n"), 10)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("*3\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$11\r\nrequirepass\r\n"), 20)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("*2\r\n$3\r\nACL\r\n$6\r\nWHOAMI\r\n"), 30)

	// RESP3 replies: map (%), set (~), verbatim string (=), blob error (!), double (,), push (>).
	resp := "%1\r\n+k\r\n,3.14\r\n~1\r\n=7\r\ntxt:foo\r\n!10\r\nERR secret\r\n"
	txns, _ := p.Feed(protocol.DirRX, ebpf.RoleClient, []byte(resp), 100)
	if len(txns) != 3 {
		t.Fatalf("expected 3 RESP3 txns, got %d (%+v)", len(txns), txns)
	}
	if txns[0].Endpoint != "EVAL" || txns[1].Endpoint != "CONFIG" || txns[2].Endpoint != "ACL" || !txns[2].IsError {
		t.Fatalf("unexpected sensitive cmd / RESP3 txns: %+v", txns)
	}

	// Oversized (>16KB) bulk reply drains cleanly without breaking next reply.
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("*2\r\n$3\r\nGET\r\n$6\r\nuser:1\r\n"), 200)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("PING\r\n"), 210)
	bigPayload := make([]byte, MaxStreamBufBytes+100)
	for i := range bigPayload {
		bigPayload[i] = 'x'
	}
	bigReply := append([]byte("$16484\r\n"), bigPayload...)
	bigReply = append(bigReply, []byte("\r\n+PONG\r\n")...)
	txns, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, bigReply, 500)
	if len(txns) != 2 || txns[0].Endpoint != "GET user:*" || txns[1].Endpoint != "PING" {
		t.Fatalf("expected oversized drain + PONG resync, got %+v", txns)
	}
}

func TestParser_RESP3PushMidArrayOversizedAndMultiWriteTruncated(t *testing.T) {
	// 1. RESP3 push frame (>) must not pop pending FIFO.
	p := NewParser()
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("*2\r\n$3\r\nGET\r\n$6\r\nuser:1\r\n"), 10)
	txns, _ := p.Feed(protocol.DirRX, ebpf.RoleClient, []byte(">2\r\n+invalidate\r\n*1\r\n$3\r\nfoo\r\n+OK\r\n"), 20)
	if len(txns) != 1 || txns[0].Endpoint != "GET user:*" || txns[0].IsError {
		t.Fatalf("expected RESP3 push ignored and +OK paired with GET user:*, got %+v", txns)
	}

	// 2. Oversized mid-array request element (SET user:1 <20KB> EX 60) must drain trailing elements.
	p = NewParser()
	bigReqVal := make([]byte, 20480)
	for i := range bigReqVal {
		bigReqVal[i] = 'v'
	}
	setCmd := append([]byte("*5\r\n$3\r\nSET\r\n$6\r\nuser:1\r\n$20480\r\n"), bigReqVal...)
	setCmd = append(setCmd, []byte("\r\n$2\r\nEX\r\n$2\r\n60\r\nPING\r\n")...)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, setCmd, 100)
	txns, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("+OK\r\n+PONG\r\n"), 200)
	if len(txns) != 2 || txns[0].Endpoint != "SET user:*" || txns[1].Endpoint != "PING" {
		t.Fatalf("expected SET user:* + PING with zero bogus EX/60 cmds, got %+v", txns)
	}

	// 3. Oversized mid-array reply element (MGET returning [<16484B>, "bar"]) must drain trailing "bar".
	p = NewParser()
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("*2\r\n$4\r\nMGET\r\n$6\r\nuser:1\r\n"), 300)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("PING\r\n"), 310)
	bigRespVal := make([]byte, MaxStreamBufBytes+100)
	for i := range bigRespVal {
		bigRespVal[i] = 'r'
	}
	mgetReply := append([]byte("*2\r\n$16484\r\n"), bigRespVal...)
	mgetReply = append(mgetReply, []byte("\r\n$3\r\nbar\r\n+PONG\r\n")...)
	txns, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, mgetReply, 400)
	if len(txns) != 2 || txns[0].Endpoint != "MGET user:*" || txns[1].Endpoint != "PING" {
		t.Fatalf("expected MGET user:* + PING after mid-array drain, got %+v", txns)
	}

	// 4. Multi-write truncated >16KB bulk reply (8 + 20000 + 2 = 20010 = 16384 + 3626).
	p = NewParser()
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("*2\r\n$3\r\nGET\r\n$6\r\nuser:1\r\n"), 500)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("PING\r\n"), 510)
	w1 := append([]byte("$20000\r\n"), make([]byte, 1016)...)
	txns, _ = p.FeedChunk(protocol.DirRX, ebpf.RoleClient, w1, 16384, 520)
	if len(txns) != 1 || txns[0].Endpoint != "GET user:*" {
		t.Fatalf("expected GET user:* emitted on first truncated chunk, got %+v", txns)
	}
	if txns, _ = p.FeedChunk(protocol.DirRX, ebpf.RoleClient, make([]byte, 1024), 3626, 530); len(txns) != 0 {
		t.Fatalf("expected second truncated chunk drained silently, got %+v", txns)
	}
	txns, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("+PONG\r\n"), 540)
	if len(txns) != 1 || txns[0].Endpoint != "PING" {
		t.Fatalf("expected PING after multi-write truncated drain, got %+v", txns)
	}

	// 5. Deeply nested frame (> maxRESPDepth) advances instead of stalling respBuf.
	p = NewParser()
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("PING\r\n"), 600)
	deep := append([]byte(strings.Repeat("*1\r\n", maxRESPDepth+2)), []byte("+PONG\r\n")...)
	txns, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, deep, 610)
	if len(txns) != 1 || txns[0].Endpoint != "PING" {
		t.Fatalf("expected parser to resync past excessive RESP nesting, got %+v", txns)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("*2\r\n$3\r\nGET\r\n$6\r\nuser:1\r\n"), []byte("$5\r\nhello\r\n"))
	f.Add([]byte("PING\r\n"), []byte("-ERR boom\r\n"))

	f.Fuzz(func(t *testing.T, req, resp []byte) {
		p := NewParser()
		_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, req, 10)
		_, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, resp, 20)
	})
}
