package protocol

import "bytes"

var httpPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("PATCH "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("HTTP/1."),
}

// Sniff classifies the L7 protocol of a connection from its initial payload bytes.
// Strict precedence per spec: HTTP/1.1 -> Redis RESP -> MySQL Wire -> Unknown.
func Sniff(data []byte) Protocol {
	if len(data) == 0 {
		return ProtoUnknown
	}

	if isHTTP1(data) {
		return ProtoHTTP1
	}
	if isRedisRESP(data) {
		return ProtoRedis
	}
	if isMySQLWire(data) {
		return ProtoMySQL
	}

	return ProtoUnknown
}

func isHTTP1(data []byte) bool {
	for _, prefix := range httpPrefixes {
		if bytes.HasPrefix(data, prefix) {
			return true
		}
	}
	return false
}

func isRedisRESP(data []byte) bool {
	if bytes.HasPrefix(data, []byte("PING\r\n")) {
		return true
	}
	if data[0] != '*' {
		return false
	}
	// Expect "*<digits>\r\n$" for standard RESP command arrays.
	i := 1
	for i < len(data) && data[i] >= '0' && data[i] <= '9' {
		i++
	}
	if i == 1 || i+2 >= len(data) {
		return false
	}
	return data[i] == '\r' && data[i+1] == '\n' && data[i+2] == '$'
}

func isMySQLWire(data []byte) bool {
	if len(data) < 5 {
		return false
	}
	pktLen := int(data[0]) | int(data[1])<<8 | int(data[2])<<16
	seq := data[3]
	cmd := data[4]

	if pktLen < 1 || pktLen > (1<<24)-1 || seq != 0 {
		return false
	}

	switch cmd {
	case 0x01, // COM_QUIT
		0x03, // COM_QUERY
		0x0e, // COM_PING
		0x16, // COM_STMT_PREPARE
		0x17: // COM_STMT_EXECUTE
		return true
	case 0x0a: // Server Initial Handshake Greeting (protocol_version = 10)
		return isMySQLHandshakeGreeting(data, pktLen)
	default:
		return false
	}
}

func isMySQLHandshakeGreeting(data []byte, pktLen int) bool {
	if len(data) < 7 || pktLen < 4 || pktLen > 4096 {
		return false
	}
	limit := 4 + pktLen
	if limit > len(data) {
		limit = len(data)
	}
	// Require a non-empty, printable ASCII, NUL-terminated server version string.
	nul := bytes.IndexByte(data[5:limit], 0x00)
	if nul <= 0 {
		return false
	}
	for _, b := range data[5 : 5+nul] {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}
