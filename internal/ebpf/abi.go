package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	EventHeaderSize = 104
	MaxPayloadSize  = 1024
	TaskCommLen     = 16
)

type EventType uint8

const (
	EventConnOpen  EventType = 1
	EventConnClose EventType = 2
	EventDataTX    EventType = 3
	EventDataRX    EventType = 4
	EventTLSTX     EventType = 5
	EventTLSRX     EventType = 6
)

func (t EventType) String() string {
	switch t {
	case EventConnOpen:
		return "CONN_OPEN"
	case EventConnClose:
		return "CONN_CLOSE"
	case EventDataTX:
		return "DATA_TX"
	case EventDataRX:
		return "DATA_RX"
	case EventTLSTX:
		return "TLS_TX"
	case EventTLSRX:
		return "TLS_RX"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

type ConnRole uint8

const (
	RoleUnknown ConnRole = 0
	RoleClient  ConnRole = 1
	RoleServer  ConnRole = 2
)

func (r ConnRole) String() string {
	switch r {
	case RoleClient:
		return "CLIENT"
	case RoleServer:
		return "SERVER"
	default:
		return "UNKNOWN"
	}
}

type AddrFamily uint8

const (
	AddrUnknown AddrFamily = 0
	AddrIPv4    AddrFamily = 2  // AF_INET
	AddrIPv6    AddrFamily = 10 // AF_INET6
)

func (f AddrFamily) String() string {
	switch f {
	case AddrIPv4:
		return "IPv4"
	case AddrIPv6:
		return "IPv6"
	default:
		return fmt.Sprintf("AF(%d)", f)
	}
}

// SockTuple mirrors C struct sock_tuple_t (40 bytes) after decoding.
type SockTuple struct {
	SrcIP   netip.Addr
	DstIP   netip.Addr
	SrcPort uint16
	DstPort uint16
	Family  AddrFamily
	Role    ConnRole
}

// Event mirrors C struct probe_event_t (104-byte fixed header + variable payload).
type Event struct {
	TsNs       uint64
	CgroupID   uint64
	ConnSeq    uint64
	Tgid       uint32
	Pid        uint32
	FD         int32
	OrigLen    uint32
	PayloadLen uint16
	EventType  EventType
	IsTLS      bool
	Comm       string
	Tuple      SockTuple
	Payload    []byte
}

// Stats mirrors C struct probe_stats_t (40 bytes, exact field layout).
type Stats struct {
	EventsEmitted   uint64
	RingbufDrops    uint64
	MapFullDrops    uint64
	TruncatedEvents uint64
	TLSSuppressed   uint64
}

// Config mirrors C struct probe_config_t (24 bytes, exact field layout).
type Config struct {
	SelfTgid       uint32
	FilterTgid     uint32
	FilterCgroupID uint64
	MaxPayload     uint32
	EnableTLS      uint8
	Pad            [3]byte
}

// ConnKeyABI mirrors C struct conn_key_t (8 bytes, exact field layout).
type ConnKeyABI struct {
	Tgid uint32
	FD   int32
}

// SockTupleABI mirrors C struct sock_tuple_t (40 bytes, exact field layout).
type SockTupleABI struct {
	SrcIP   [16]byte
	DstIP   [16]byte
	SrcPort uint16
	DstPort uint16
	Family  uint8
	Role    uint8
	Pad     [2]byte
}

// ConnInfoABI mirrors C struct conn_info_t (72 bytes, exact field layout).
type ConnInfoABI struct {
	ConnSeq uint64
	SockPtr uint64
	LastTs  uint64
	Tuple   SockTupleABI
	IsTLS   uint8
	Pad     [7]byte
}

var (
	ErrTruncatedHeader = errors.New("ebpf event buffer shorter than 104-byte header")
	ErrPayloadTooLarge = errors.New("ebpf event payload_len exceeds MaxPayloadSize")
	ErrTruncatedBody   = errors.New("ebpf event buffer shorter than declared payload_len")
)

func decodeAddr(family AddrFamily, raw []byte) netip.Addr {
	switch family {
	case AddrIPv4:
		var ip4 [4]byte
		copy(ip4[:], raw[:4])
		return netip.AddrFrom4(ip4)
	case AddrIPv6:
		var ip6 [16]byte
		copy(ip6[:], raw[:16])
		addr := netip.AddrFrom16(ip6)
		// Normalize IPv4-mapped IPv6 (::ffff:x.x.x.x) emitted by dual-stack Go/Java sockets.
		if addr.Is4In6() {
			return addr.Unmap()
		}
		return addr
	default:
		return netip.Addr{}
	}
}

// DecodeEvent parses a raw RingBuffer sample using explicit offsets with zero reflection.
func DecodeEvent(raw []byte) (Event, error) {
	if len(raw) < EventHeaderSize {
		return Event{}, fmt.Errorf("%w: got %d bytes", ErrTruncatedHeader, len(raw))
	}

	payloadLen := binary.LittleEndian.Uint16(raw[40:42])
	if payloadLen > MaxPayloadSize {
		return Event{}, fmt.Errorf("%w: %d", ErrPayloadTooLarge, payloadLen)
	}
	totalLen := EventHeaderSize + int(payloadLen)
	if len(raw) < totalLen {
		return Event{}, fmt.Errorf("%w: need %d, got %d", ErrTruncatedBody, totalLen, len(raw))
	}

	commBytes := raw[44:60]
	if idx := bytes.IndexByte(commBytes, 0); idx >= 0 {
		commBytes = commBytes[:idx]
	}

	family := AddrFamily(raw[96])
	role := ConnRole(raw[97])

	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		copy(payload, raw[EventHeaderSize:totalLen])
	}

	return Event{
		TsNs:       binary.LittleEndian.Uint64(raw[0:8]),
		CgroupID:   binary.LittleEndian.Uint64(raw[8:16]),
		ConnSeq:    binary.LittleEndian.Uint64(raw[16:24]),
		Tgid:       binary.LittleEndian.Uint32(raw[24:28]),
		Pid:        binary.LittleEndian.Uint32(raw[28:32]),
		FD:         int32(binary.LittleEndian.Uint32(raw[32:36])),
		OrigLen:    binary.LittleEndian.Uint32(raw[36:40]),
		PayloadLen: payloadLen,
		EventType:  EventType(raw[42]),
		IsTLS:      raw[43] != 0,
		Comm:       string(commBytes),
		Tuple: SockTuple{
			SrcIP:   decodeAddr(family, raw[60:76]),
			DstIP:   decodeAddr(family, raw[76:92]),
			SrcPort: binary.LittleEndian.Uint16(raw[92:94]),
			DstPort: binary.LittleEndian.Uint16(raw[94:96]),
			Family:  family,
			Role:    role,
		},
		Payload: payload,
	}, nil
}
