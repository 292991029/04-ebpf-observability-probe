package protocol

import "testing"

func TestSniff(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want Protocol
	}{
		{"empty", nil, ProtoUnknown},
		{"http get", []byte("GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n"), ProtoHTTP1},
		{"http post", []byte("POST /orders HTTP/1.1\r\n"), ProtoHTTP1},
		{"http response", []byte("HTTP/1.1 200 OK\r\n"), ProtoHTTP1},
		{"redis get", []byte("*2\r\n$3\r\nGET\r\n$4\r\nuser\r\n"), ProtoRedis},
		{"redis inline ping", []byte("PING\r\n"), ProtoRedis},
		{"redis malformed array", []byte("*abc\r\n$1\r\n"), ProtoUnknown},
		{"mysql com_query", []byte{0x09, 0x00, 0x00, 0x00, 0x03, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1'}, ProtoMySQL},
		{"mysql com_stmt_prepare", []byte{0x05, 0x00, 0x00, 0x00, 0x16, 'S', 'E', 'L', 'E'}, ProtoMySQL},
		{"mysql server handshake greeting", []byte{0x0d, 0x00, 0x00, 0x00, 0x0a, '8', '.', '0', '.', '3', '6', 0x00, 0x01, 0x02, 0x03, 0x04, 0x05}, ProtoMySQL},
		{"mysql handshake bogus non-ascii", []byte{0x09, 0x00, 0x00, 0x00, 0x0a, 0xff, 0xfe, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05}, ProtoUnknown},
		{"mysql bad seq", []byte{0x05, 0x00, 0x00, 0x01, 0x03, 'S', 'E', 'L', 'E'}, ProtoUnknown},
		{"mysql too short", []byte{0x05, 0x00, 0x00, 0x00}, ProtoUnknown},
		{"binary noise", []byte{0x16, 0x03, 0x01, 0x02, 0x00}, ProtoUnknown},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Sniff(tc.data); got != tc.want {
				t.Fatalf("Sniff(%q) = %s, want %s", tc.data, got, tc.want)
			}
		})
	}
}
