package stream

import (
	"net/netip"
	"sync"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
)

const (
	defaultDedupTTL     = 5 * time.Second
	maxDedupEntries     = 4096
)

type flowKey struct {
	serverIP   netip.Addr
	serverPort uint16
	clientIP   netip.Addr
	clientPort uint16
}

// SameHostDedup prevents double-counting QPS when both the client and server sides
// of a loopback / same-host TCP connection are observed on the same machine.
type SameHostDedup struct {
	mu      sync.Mutex
	ttl     time.Duration
	maxSize int
	seen    map[flowKey]time.Time
}

func NewSameHostDedup(ttl time.Duration) *SameHostDedup {
	if ttl <= 0 {
		ttl = defaultDedupTTL
	}
	return &SameHostDedup{
		ttl:     ttl,
		maxSize: maxDedupEntries,
		seen:    make(map[flowKey]time.Time),
	}
}

func (d *SameHostDedup) ObserveServer(tuple ebpf.SockTuple, now time.Time) {
	if !tuple.SrcIP.IsValid() || !tuple.DstIP.IsValid() {
		return
	}
	k := flowKey{
		serverIP:   tuple.SrcIP.Unmap(),
		serverPort: tuple.SrcPort,
		clientIP:   tuple.DstIP.Unmap(),
		clientPort: tuple.DstPort,
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.seen) >= d.maxSize {
		d.evictExpiredLocked(now)
		if len(d.seen) >= d.maxSize {
			clear(d.seen)
		}
	}
	d.seen[k] = now
}

// IsMirroredClient reports whether the local server side of this client connection
// was observed within the dedup TTL window.
func (d *SameHostDedup) IsMirroredClient(tuple ebpf.SockTuple, now time.Time) bool {
	if !tuple.SrcIP.IsValid() || !tuple.DstIP.IsValid() {
		return false
	}
	k := flowKey{
		serverIP:   tuple.DstIP.Unmap(),
		serverPort: tuple.DstPort,
		clientIP:   tuple.SrcIP.Unmap(),
		clientPort: tuple.SrcPort,
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	ts, ok := d.seen[k]
	if !ok {
		return false
	}
	if now.Sub(ts) > d.ttl {
		delete(d.seen, k)
		return false
	}
	return true
}

func (d *SameHostDedup) evictExpiredLocked(now time.Time) {
	for k, ts := range d.seen {
		if now.Sub(ts) > d.ttl {
			delete(d.seen, k)
		}
	}
}
