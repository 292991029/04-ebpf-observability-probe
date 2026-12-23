package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func buildTestEventBytes(
	tsNs, cgroupID, connSeq uint64,
	tgid, pid uint32,
	fd int32,
	origLen uint32,
	payloadLen uint16,
	eventType EventType,
	isTLS uint8,
	comm string,
	srcIP, dstIP [16]byte,
	srcPort, dstPort uint16,
	family AddrFamily,
	role ConnRole,
	payload []byte,
) []byte {
	buf := make([]byte, EventHeaderSize+len(payload))
	binary.LittleEndian.PutUint64(buf[0:8], tsNs)
	binary.LittleEndian.PutUint64(buf[8:16], cgroupID)
	binary.LittleEndian.PutUint64(buf[16:24], connSeq)
	binary.LittleEndian.PutUint32(buf[24:28], tgid)
	binary.LittleEndian.PutUint32(buf[28:32], pid)
	binary.LittleEndian.PutUint32(buf[32:36], uint32(fd))
	binary.LittleEndian.PutUint32(buf[36:40], origLen)
	binary.LittleEndian.PutUint16(buf[40:42], payloadLen)
	buf[42] = byte(eventType)
	buf[43] = isTLS
	copy(buf[44:60], comm)
	copy(buf[60:76], srcIP[:])
	copy(buf[76:92], dstIP[:])
	binary.LittleEndian.PutUint16(buf[92:94], srcPort)
	binary.LittleEndian.PutUint16(buf[94:96], dstPort)
	buf[96] = byte(family)
	buf[97] = byte(role)
	copy(buf[EventHeaderSize:], payload)
	return buf
}

func TestDecodeEvent_IPv4Open(t *testing.T) {
	var srcIP, dstIP [16]byte
	copy(srcIP[:4], []byte{10, 0, 0, 2})
	copy(dstIP[:4], []byte{10, 0, 0, 5})

	raw := buildTestEventBytes(
		123456789, 4096, 42,
		1001, 1002, 7,
		0, 0,
		EventConnOpen, 0,
		"curl",
		srcIP, dstIP,
		54321, 8080,
		AddrIPv4, RoleClient,
		nil,
	)

	evt, err := DecodeEvent(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if evt.TsNs != 123456789 || evt.CgroupID != 4096 || evt.ConnSeq != 42 {
		t.Fatalf("unexpected timestamps/ids: %+v", evt)
	}
	if evt.Tgid != 1001 || evt.Pid != 1002 || evt.FD != 7 {
		t.Fatalf("unexpected process/fd fields: %+v", evt)
	}
	if evt.EventType != EventConnOpen || evt.IsTLS || evt.Comm != "curl" {
		t.Fatalf("unexpected metadata: %+v", evt)
	}
	if evt.Tuple.SrcIP != netip.MustParseAddr("10.0.0.2") || evt.Tuple.DstIP != netip.MustParseAddr("10.0.0.5") {
		t.Fatalf("unexpected IPs: %+v", evt.Tuple)
	}
	if evt.Tuple.SrcPort != 54321 || evt.Tuple.DstPort != 8080 || evt.Tuple.Family != AddrIPv4 || evt.Tuple.Role != RoleClient {
		t.Fatalf("unexpected tuple fields: %+v", evt.Tuple)
	}
	if len(evt.Payload) != 0 {
		t.Fatalf("expected empty payload, got %d bytes", len(evt.Payload))
	}
}

func TestDecodeEvent_IPv6AndMappedIPv4(t *testing.T) {
	mapped := netip.MustParseAddr("::ffff:127.0.0.1").As16()
	pureV6 := netip.MustParseAddr("2001:db8::1").As16()

	raw := buildTestEventBytes(
		99, 100, 1,
		2000, 2001, 5,
		0, 0,
		EventConnOpen, 0,
		"api-server",
		mapped, pureV6,
		8080, 50000,
		AddrIPv6, RoleServer,
		nil,
	)

	evt, err := DecodeEvent(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if evt.Tuple.SrcIP != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("expected mapped IPv4 to unmap to 127.0.0.1, got %v", evt.Tuple.SrcIP)
	}
	if evt.Tuple.DstIP != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("unexpected IPv6 dst: %v", evt.Tuple.DstIP)
	}
	if evt.Tuple.Role != RoleServer {
		t.Fatalf("expected SERVER role, got %v", evt.Tuple.Role)
	}
}

func TestDecodeEvent_WithPayloadCopyIsolation(t *testing.T) {
	payload := []byte("GET /health HTTP/1.1\r\n")
	raw := buildTestEventBytes(
		1, 2, 3,
		10, 11, 4,
		uint32(len(payload)), uint16(len(payload)),
		EventDataTX, 0,
		"nginx",
		[16]byte{}, [16]byte{},
		0, 0,
		AddrIPv4, RoleClient,
		payload,
	)

	evt, err := DecodeEvent(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(evt.Payload, payload) {
		t.Fatalf("payload mismatch: got %q, want %q", evt.Payload, payload)
	}

	// Mutating ringbuf backing slice must not alter decoded event payload.
	raw[EventHeaderSize] = 'X'
	if evt.Payload[0] != 'G' {
		t.Fatalf("decoded payload aliased ringbuf backing buffer")
	}
}

func TestDecodeEvent_InvalidBuffers(t *testing.T) {
	t.Run("short header", func(t *testing.T) {
		_, err := DecodeEvent(make([]byte, EventHeaderSize-1))
		if !errors.Is(err, ErrTruncatedHeader) {
			t.Fatalf("expected ErrTruncatedHeader, got %v", err)
		}
	})

	t.Run("payload exceeds max", func(t *testing.T) {
		raw := make([]byte, EventHeaderSize)
		binary.LittleEndian.PutUint16(raw[40:42], MaxPayloadSize+1)
		_, err := DecodeEvent(raw)
		if !errors.Is(err, ErrPayloadTooLarge) {
			t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
		}
	})

	t.Run("truncated body", func(t *testing.T) {
		raw := make([]byte, EventHeaderSize+4)
		binary.LittleEndian.PutUint16(raw[40:42], 16)
		_, err := DecodeEvent(raw)
		if !errors.Is(err, ErrTruncatedBody) {
			t.Fatalf("expected ErrTruncatedBody, got %v", err)
		}
	})
}

func TestConfigAndStatsLayout(t *testing.T) {
	if got := binary.Size(Stats{}); got != 40 {
		t.Fatalf("Stats size = %d, want 40 (must match C struct probe_stats_t)", got)
	}
	if got := binary.Size(Config{}); got != 24 {
		t.Fatalf("Config size = %d, want 24 (must match C struct probe_config_t)", got)
	}
	if got := binary.Size(ConnKeyABI{}); got != 8 {
		t.Fatalf("ConnKeyABI size = %d, want 8 (must match C struct conn_key_t)", got)
	}
	if got := binary.Size(SockTupleABI{}); got != 40 {
		t.Fatalf("SockTupleABI size = %d, want 40 (must match C struct sock_tuple_t)", got)
	}
	if got := binary.Size(ConnInfoABI{}); got != 72 {
		t.Fatalf("ConnInfoABI size = %d, want 72 (must match C struct conn_info_t)", got)
	}
}
