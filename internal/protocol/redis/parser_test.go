package redis

import (
	"strings"
	"testing"

	"github.com/mini-pixie/ebpf-observability-probe/internal/ebpf"
	"github.com/mini-pixie/ebpf-observability-probe/internal/protocol"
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

func FuzzParse(f *testing.F) {
	f.Add([]byte("*2\r\n$3\r\nGET\r\n$6\r\nuser:1\r\n"), []byte("$5\r\nhello\r\n"))
	f.Add([]byte("PING\r\n"), []byte("-ERR boom\r\n"))

	f.Fuzz(func(t *testing.T, req, resp []byte) {
		p := NewParser()
		_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, req, 10)
		_, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, resp, 20)
	})
}
