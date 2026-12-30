//go:build linux

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	ciliumebpf "github.com/cilium/ebpf"

	"github.com/292991029/04-ebpf-observability-probe/internal/discovery"
)

// Loader owns the lifecycle of compiled eBPF programs, attached links, and the RingBuffer reader.
type Loader struct {
	objs             probeObjects
	links            []link.Link
	attachedTLSPaths []string
	reader           *ringbuf.Reader
	closeOnce        sync.Once
	closeErr         error
}

// LoaderOption configures optional attachments on Loader initialization.
type LoaderOption func(*loaderOptions)

type loaderOptions struct {
	openSSLLibs []discovery.OpenSSLLib
}

// WithOpenSSLLibs provides deduplicated libssl libraries to attach TLS uprobes/uretprobes to.
func WithOpenSSLLibs(libs []discovery.OpenSSLLib) LoaderOption {
	return func(o *loaderOptions) {
		o.openSSLLibs = libs
	}
}

// AttachedTLSPaths returns the OpenSSL shared library paths successfully attached.
func (l *Loader) AttachedTLSPaths() []string {
	out := make([]string, len(l.attachedTLSPaths))
	copy(out, l.attachedTLSPaths)
	return out
}

// NewLoader loads eBPF objects, writes runtime config, attaches L4/L7/TLS hooks, and opens RingBuffer.
func NewLoader(cfg Config, opts ...LoaderOption) (*Loader, error) {
	var lo loaderOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&lo)
		}
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		slog.Warn("failed to remove memlock rlimit; continuing (kernels >= 5.11 use cgroup memcg accounting)", "err", err)
	}

	l := &Loader{}
	if err := loadProbeObjects(&l.objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	cfg.SelfTgid = uint32(os.Getpid())
	if cfg.MaxPayload == 0 || cfg.MaxPayload > MaxPayloadSize {
		cfg.MaxPayload = MaxPayloadSize
	}
	var key uint32
	if err := l.objs.ProbeConfig.Update(&key, &cfg, 0); err != nil {
		_ = l.objs.Close()
		return nil, fmt.Errorf("write probe_config: %w", err)
	}

	attach := func(name string, fn func() (link.Link, error)) error {
		lnk, err := fn()
		if err != nil {
			_ = l.Close()
			return fmt.Errorf("attach %s: %w", name, err)
		}
		l.links = append(l.links, lnk)
		return nil
	}

	hooks := []struct {
		name string
		fn   func() (link.Link, error)
	}{
		{"tp/sys_enter_connect", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_connect", l.objs.TpSysEnterConnect, nil)
		}},
		{"kprobe/tcp_v4_connect", func() (link.Link, error) {
			return link.Kprobe("tcp_v4_connect", l.objs.KpTcpV4Connect, nil)
		}},
		{"kprobe/tcp_v6_connect", func() (link.Link, error) {
			return link.Kprobe("tcp_v6_connect", l.objs.KpTcpV6Connect, nil)
		}},
		{"tp/sys_exit_connect", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_exit_connect", l.objs.TpSysExitConnect, nil)
		}},
		{"kretprobe/inet_csk_accept", func() (link.Link, error) {
			return link.Kretprobe("inet_csk_accept", l.objs.KrpInetCskAccept, nil)
		}},
		{"tp/sys_exit_accept", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_exit_accept", l.objs.TpSysExitAccept, nil)
		}},
		{"tp/sys_exit_accept4", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_exit_accept4", l.objs.TpSysExitAccept4, nil)
		}},
		{"tp/sys_enter_close", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_close", l.objs.TpSysEnterClose, nil)
		}},
		{"kprobe/tcp_close", func() (link.Link, error) {
			return link.Kprobe("tcp_close", l.objs.KpTcpClose, nil)
		}},
		// Phase 2: Syscall payload capture tracepoints (TX)
		{"tp/sys_enter_write", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_write", l.objs.TpSysEnterWrite, nil)
		}},
		{"tp/sys_exit_write", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_exit_write", l.objs.TpSysExitWrite, nil)
		}},
		{"tp/sys_enter_sendto", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_sendto", l.objs.TpSysEnterSendto, nil)
		}},
		{"tp/sys_exit_sendto", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_exit_sendto", l.objs.TpSysExitSendto, nil)
		}},
		{"tp/sys_enter_writev", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_writev", l.objs.TpSysEnterWritev, nil)
		}},
		{"tp/sys_exit_writev", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_exit_writev", l.objs.TpSysExitWritev, nil)
		}},
		// Phase 2: Syscall payload capture tracepoints (RX)
		{"tp/sys_enter_read", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_read", l.objs.TpSysEnterRead, nil)
		}},
		{"tp/sys_exit_read", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_exit_read", l.objs.TpSysExitRead, nil)
		}},
		{"tp/sys_enter_recvfrom", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_recvfrom", l.objs.TpSysEnterRecvfrom, nil)
		}},
		{"tp/sys_exit_recvfrom", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_exit_recvfrom", l.objs.TpSysExitRecvfrom, nil)
		}},
		{"tp/sys_enter_readv", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_enter_readv", l.objs.TpSysEnterReadv, nil)
		}},
		{"tp/sys_exit_readv", func() (link.Link, error) {
			return link.Tracepoint("syscalls", "sys_exit_readv", l.objs.TpSysExitReadv, nil)
		}},
	}

	for _, h := range hooks {
		if err := attach(h.name, h.fn); err != nil {
			return nil, err
		}
	}

	// Phase 3: Optional OpenSSL TLS uprobes / uretprobes.
	if cfg.EnableTLS != 0 && len(lo.openSSLLibs) > 0 {
		for _, lib := range lo.openSSLLibs {
			ex, err := link.OpenExecutable(lib.Path)
			if err != nil {
				slog.Warn("failed to open OpenSSL library; skipping", "lib", lib.Path, "err", err)
				continue
			}
			attachedDataProbe := false
			for _, sym := range lib.Symbols {
				if sym == "SSL_free" {
					lnk, err := ex.Uprobe(sym, l.objs.UpSslFree, nil)
					if err != nil {
						slog.Warn("failed to attach OpenSSL uprobe; skipping symbol", "lib", lib.Path, "symbol", sym, "err", err)
						continue
					}
					l.links = append(l.links, lnk)
					continue
				}

				var enterProg, exitProg *ciliumebpf.Program
				isDataProbe := false
				switch sym {
				case "SSL_write":
					enterProg, exitProg = l.objs.UpSslWrite, l.objs.UrpSslWrite
					isDataProbe = true
				case "SSL_write_ex":
					enterProg, exitProg = l.objs.UpSslWriteEx, l.objs.UrpSslWriteEx
					isDataProbe = true
				case "SSL_read":
					enterProg, exitProg = l.objs.UpSslRead, l.objs.UrpSslRead
					isDataProbe = true
				case "SSL_read_ex":
					enterProg, exitProg = l.objs.UpSslReadEx, l.objs.UrpSslReadEx
					isDataProbe = true
				case "SSL_do_handshake":
					enterProg, exitProg = l.objs.UpSslDoHandshake, l.objs.UrpSslDoHandshake
				case "SSL_accept":
					enterProg, exitProg = l.objs.UpSslAccept, l.objs.UrpSslAccept
				case "SSL_connect":
					enterProg, exitProg = l.objs.UpSslConnect, l.objs.UrpSslConnect
				default:
					continue
				}

				enterLink, err := ex.Uprobe(sym, enterProg, nil)
				if err != nil {
					slog.Warn("failed to attach OpenSSL uprobe; skipping symbol", "lib", lib.Path, "symbol", sym, "err", err)
					continue
				}
				exitLink, err := ex.Uretprobe(sym, exitProg, nil)
				if err != nil {
					_ = enterLink.Close()
					slog.Warn("failed to attach OpenSSL uretprobe; skipping symbol", "lib", lib.Path, "symbol", sym, "err", err)
					continue
				}
				l.links = append(l.links, enterLink, exitLink)
				if isDataProbe {
					attachedDataProbe = true
				}
			}
			if attachedDataProbe {
				l.attachedTLSPaths = append(l.attachedTLSPaths, lib.Path)
			}
		}
	}

	rd, err := ringbuf.NewReader(l.objs.Events)
	if err != nil {
		_ = l.Close()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	l.reader = rd

	return l, nil
}

// Run reads RingBuffer samples until ctx is canceled or reader is closed.
func (l *Loader) Run(ctx context.Context, out chan<- Event) error {
	go func() {
		<-ctx.Done()
		_ = l.reader.Close()
	}()

	for {
		rec, err := l.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("read ringbuf: %w", err)
		}

		evt, err := DecodeEvent(rec.RawSample)
		if err != nil {
			return fmt.Errorf("decode event: %w", err)
		}

		select {
		case out <- evt:
		case <-ctx.Done():
			return nil
		}
	}
}

// ReadStats aggregates Per-CPU counters from probe_stats.
func (l *Loader) ReadStats() (Stats, error) {
	var key uint32
	var perCPU []Stats
	if err := l.objs.ProbeStats.Lookup(&key, &perCPU); err != nil {
		return Stats{}, fmt.Errorf("lookup probe_stats: %w", err)
	}

	var total Stats
	for _, s := range perCPU {
		total.EventsEmitted += s.EventsEmitted
		total.RingbufDrops += s.RingbufDrops
		total.MapFullDrops += s.MapFullDrops
		total.TruncatedEvents += s.TruncatedEvents
		total.TLSSuppressed += s.TLSSuppressed
	}
	return total, nil
}

// SeedExistingConns pre-populates conn_info_map with already-ESTABLISHED TCP sockets
// using UpdateNoExist and high conn_seq IDs so they never collide with kernel next_conn_seq().
func (l *Loader) SeedExistingConns(conns []discovery.ExistingConn) int {
	const seedSeqBase uint64 = 1 << 62
	nowNs := uint64(time.Now().UnixNano())
	seeded := 0
	for i, c := range conns {
		if c.FD < 0 || c.Tgid == 0 {
			continue
		}
		key := ConnKeyABI{
			Tgid: c.Tgid,
			FD:   c.FD,
		}
		val := ConnInfoABI{
			ConnSeq: seedSeqBase | uint64(i+1),
			SockPtr: 0,
			LastTs:  nowNs,
			Tuple: SockTupleABI{
				SrcIP:   c.SrcIP,
				DstIP:   c.DstIP,
				SrcPort: c.SrcPort,
				DstPort: c.DstPort,
				Family:  c.Family,
				Role:    c.Role,
			},
		}
		if err := l.objs.ConnInfoMap.Update(&key, &val, ciliumebpf.UpdateNoExist); err == nil {
			seeded++
		}
	}
	return seeded
}

// Close releases resources in strict reverse order: reader -> links -> eBPF collection.
func (l *Loader) Close() error {
	l.closeOnce.Do(func() {
		var errs []error
		if l.reader != nil {
			errs = append(errs, l.reader.Close())
		}
		for i := len(l.links) - 1; i >= 0; i-- {
			if l.links[i] != nil {
				errs = append(errs, l.links[i].Close())
			}
		}
		errs = append(errs, l.objs.Close())
		l.closeErr = errors.Join(errs...)
	})
	return l.closeErr
}
