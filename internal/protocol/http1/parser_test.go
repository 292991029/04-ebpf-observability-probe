package http1

import (
	"testing"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

func TestNormalizePath(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", "/"},
		{"/", "/"},
		{"/fast?foo=bar#frag", "/fast"},
		{"/users/12345", "/users/:id"},
		{"/orders/98765/items/42?page=1", "/orders/:id/items/:id"},
		{"/items/550e8400-e29b-41d4-a716-446655440000", "/items/:id"},
		{"/tokens/0123456789abcdef0123", "/tokens/:id"},
		{"//api///v1//health/", "/api/v1/health"},
	}

	for _, tc := range tests {
		if got := NormalizePath(tc.in); got != tc.want {
			t.Fatalf("NormalizePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParser_ServerSingleAnd500(t *testing.T) {
	p := NewParser()
	req := []byte("GET /users/12345?verbose=1 HTTP/1.1\r\nHost: api.local\r\n\r\n")
	resp := []byte("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nfail")

	txns, err := p.Feed(protocol.DirRX, ebpf.RoleServer, req, 1_000_000)
	if err != nil || len(txns) != 0 {
		t.Fatalf("expected 0 txns on request, got %d (err=%v)", len(txns), err)
	}

	txns, err = p.Feed(protocol.DirTX, ebpf.RoleServer, resp, 6_500_000)
	if err != nil || len(txns) != 1 {
		t.Fatalf("expected 1 txn on response, got %d (err=%v)", len(txns), err)
	}

	tx := txns[0]
	if tx.Method != "GET" || tx.Endpoint != "/users/:id" || tx.Host != "api.local" {
		t.Fatalf("unexpected request fields: %+v", tx)
	}
	if tx.StatusCode != 500 || !tx.IsError || tx.LatencyNs != 5_500_000 {
		t.Fatalf("unexpected response fields: %+v", tx)
	}
}

func TestParser_ClientFragmentedKeepAliveAndChunked(t *testing.T) {
	p := NewParser()

	// Fragmented first POST request on client TX.
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("POST /orders/77 HTTP/1.1\r\nHost: svc\r\n"), 100)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("Content-Length: 2\r\n\r\nok"), 120)

	// Chunked response split across two chunks on client RX.
	txns, _ := p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"), 500)
	if len(txns) != 1 || txns[0].StatusCode != 201 || txns[0].Endpoint != "/orders/:id" || txns[0].LatencyNs != 380 {
		t.Fatalf("unexpected first keep-alive txn: %+v", txns)
	}

	// Finish chunked terminator before second request/response.
	_, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("0\r\n\r\n"), 550)

	// Second request on the same Keep-Alive connection.
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("GET /fast HTTP/1.1\r\nHost: svc\r\n\r\n"), 1000)
	txns, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), 1250)
	if len(txns) != 1 || txns[0].Method != "GET" || txns[0].Endpoint != "/fast" || txns[0].StatusCode != 200 || txns[0].LatencyNs != 250 {
		t.Fatalf("unexpected second keep-alive txn: %+v", txns)
	}
}

func TestParser_TruncatedBodyResync(t *testing.T) {
	p := NewParser()
	// Body claims 2048 bytes (would be truncated by kernel 1024B cap); next request arrives directly.
	_, _ = p.Feed(protocol.DirRX, ebpf.RoleServer, []byte("POST /upload HTTP/1.1\r\nContent-Length: 2048\r\n\r\npartial"), 10)
	_, _ = p.Feed(protocol.DirRX, ebpf.RoleServer, []byte("GET /fast HTTP/1.1\r\nHost: h\r\n\r\n"), 20)

	txns, _ := p.Feed(protocol.DirTX, ebpf.RoleServer, []byte("HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"), 50)
	if len(txns) != 2 {
		t.Fatalf("expected 2 resynced txns, got %d (%+v)", len(txns), txns)
	}
	if txns[0].Endpoint != "/upload" || txns[1].Endpoint != "/fast" || txns[1].StatusCode != 204 {
		t.Fatalf("unexpected resynced results: %+v", txns)
	}
}

func TestParser_MalformedInputNoPanic(t *testing.T) {
	p := NewParser()
	inputs := [][]byte{
		[]byte("NOTHTTP\r\n\r\n"),
		[]byte("GET onlytwo\r\n\r\n"),
		[]byte("HTTP/1.1 abc OK\r\n\r\n"),
		[]byte("HTTP/1.1 999 Weird\r\n\r\n"),
	}
	for _, in := range inputs {
		if _, err := p.Feed(protocol.DirRX, ebpf.RoleServer, in, 100); err != nil {
			t.Fatalf("unexpected error for %q: %v", in, err)
		}
		if _, err := p.Feed(protocol.DirTX, ebpf.RoleServer, in, 200); err != nil {
			t.Fatalf("unexpected error for %q: %v", in, err)
		}
	}
}

func TestParser_OrigLenTruncationResync(t *testing.T) {
	p := NewParser()
	// Kernel captured only first part of a 4096-byte POST body (dropped = 4096 - len(part)).
	part := []byte("POST /upload HTTP/1.1\r\nContent-Length: 4000\r\n\r\n" + "aaaa")
	_, _ = p.FeedChunk(protocol.DirRX, ebpf.RoleServer, part, 4047, 100)

	// Next Keep-Alive request must parse cleanly without being swallowed by skipReq.
	_, _ = p.FeedChunk(protocol.DirRX, ebpf.RoleServer, []byte("GET /fast HTTP/1.1\r\nHost: h\r\n\r\n"), 31, 200)
	txns, _ := p.Feed(protocol.DirTX, ebpf.RoleServer, []byte("HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"), 300)
	if len(txns) != 2 || txns[0].Endpoint != "/upload" || txns[1].Endpoint != "/fast" {
		t.Fatalf("expected /upload and /fast after truncation resync, got %+v", txns)
	}
}

func TestParser_1xxHeadNoBodyChunkedReqAndRawTargetRedaction(t *testing.T) {
	p := NewParser()

	// 1xx interim response must not pop pending[0]; query string must not leak into RawTarget.
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("POST /items?token=secret123 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n"), 100)
	if txns, _ := p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("HTTP/1.1 100 Continue\r\n\r\n"), 120); len(txns) != 0 {
		t.Fatalf("100 Continue must not emit a txn: %+v", txns)
	}
	txns, _ := p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok"), 300)
	if len(txns) != 1 || txns[0].StatusCode != 201 || txns[0].RawTarget != "/items" || txns[0].Endpoint != "/items" {
		t.Fatalf("unexpected txn after 100 Continue: %+v", txns)
	}

	// HEAD response with Content-Length must not swallow the next response.
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("HEAD /blob HTTP/1.1\r\nHost: h\r\n\r\n"), 400)
	_, _ = p.Feed(protocol.DirTX, ebpf.RoleClient, []byte("GET /next HTTP/1.1\r\nHost: h\r\n\r\n"), 410)
	txns, _ = p.Feed(protocol.DirRX, ebpf.RoleClient, []byte("HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\nHTTP/1.1 304 Not Modified\r\nContent-Length: 512\r\n\r\n"), 500)
	if len(txns) != 2 || txns[0].Method != "HEAD" || txns[1].Method != "GET" || txns[1].StatusCode != 304 {
		t.Fatalf("expected HEAD and GET/304 without body skipping, got %+v", txns)
	}

	// >1 KB truncated header fragment is dropped on OrigLen > len(data) so the next request parses.
	bigHdr := []byte("GET /oversized HTTP/1.1\r\nX-Pad: " + string(make([]byte, 1000)))
	_, _ = p.FeedChunk(protocol.DirRX, ebpf.RoleServer, bigHdr, 2048, 600)
	_, _ = p.FeedChunk(protocol.DirRX, ebpf.RoleServer, []byte("GET /ok HTTP/1.1\r\nHost: h\r\n\r\n"), 29, 700)
	txns, _ = p.Feed(protocol.DirTX, ebpf.RoleServer, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), 800)
	if len(txns) != 1 || txns[0].Endpoint != "/ok" {
		t.Fatalf("expected /ok after >1KB truncated header drain, got %+v", txns)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("GET /fast HTTP/1.1\r\nHost: x\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	f.Add([]byte("POST /a/1 HTTP/1.1\r\nContent-Length: 5\r\n\r\n12345"), []byte("HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"))

	f.Fuzz(func(t *testing.T, reqData, respData []byte) {
		p := NewParser()
		_, _ = p.Feed(protocol.DirRX, ebpf.RoleServer, reqData, 100)
		_, _ = p.Feed(protocol.DirTX, ebpf.RoleServer, respData, 200)
	})
}
