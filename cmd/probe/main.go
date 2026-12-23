//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mini-pixie/ebpf-observability-probe/internal/aggregator"
	"github.com/mini-pixie/ebpf-observability-probe/internal/discovery"
	"github.com/mini-pixie/ebpf-observability-probe/internal/ebpf"
	"github.com/mini-pixie/ebpf-observability-probe/internal/exporter"
	"github.com/mini-pixie/ebpf-observability-probe/internal/protocol"
	"github.com/mini-pixie/ebpf-observability-probe/internal/stream"
	"github.com/mini-pixie/ebpf-observability-probe/internal/tui"
)

type runtimeProvider struct {
	agg        *aggregator.Aggregator
	mu         sync.RWMutex
	health     tui.HealthSnapshot
	kernelInfo string
	tlsLibs    []string
}

func (p *runtimeProvider) AggSnapshot(now time.Time) aggregator.Snapshot {
	return p.agg.Snapshot(now)
}

func (p *runtimeProvider) HealthSnapshot() tui.HealthSnapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.health
}

func (p *runtimeProvider) setHealth(st ebpf.Stats, rs stream.Stats, cardOverflows uint64) {
	p.mu.Lock()
	p.health = tui.HealthSnapshot{
		KernelInfo:      p.kernelInfo,
		TLSLibs:         p.tlsLibs,
		ActiveConns:     rs.ActiveConns,
		RingbufDrops:    st.RingbufDrops,
		MapFullDrops:    st.MapFullDrops,
		EventsEmitted:   st.EventsEmitted,
		StreamOverflows: rs.StreamOverflows,
		CardOverflows:   cardOverflows,
	}
	p.mu.Unlock()
}

func parseLogLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func formatAddrPort(ip netip.Addr, port uint16) string {
	if !ip.IsValid() {
		return fmt.Sprintf("?:%d", port)
	}
	if ip.Is6() {
		return fmt.Sprintf("[%s]:%d", ip, port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func readKernelRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return "Linux eBPF"
	}
	b := make([]byte, 0, len(uts.Release))
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return "Kernel " + string(b)
}

func main() {
	var (
		filterPID      uint
		filterCgroupID uint64
		mode           string
		enableTLS      bool
		sslLibsFlag    string
		slowSQL        time.Duration
		idleTimeout    time.Duration
		window         time.Duration
		metricsAddr    string
		snapshotOut    string
		headless       bool
		logLevel       string
	)
	flag.UintVar(&filterPID, "pid", 0, "Only trace a specific TGID/PID (0 = all)")
	flag.Uint64Var(&filterCgroupID, "cgroup-id", 0, "Only trace a specific cgroup v2 ID (0 = all)")
	flag.StringVar(&mode, "mode", "l7", "Output mode: l7 (default) or l4 (connection lifecycle)")
	flag.BoolVar(&enableTLS, "enable-tls", true, "Attach OpenSSL uprobes for HTTPS plaintext capture")
	flag.StringVar(&sslLibsFlag, "ssl-lib", "", "Comma-separated explicit libssl.so paths (optional)")
	flag.DurationVar(&slowSQL, "slow-sql", 50*time.Millisecond, "MySQL slow query threshold")
	flag.DurationVar(&idleTimeout, "idle-timeout", 60*time.Second, "Idle connection GC timeout in l7 mode")
	flag.DurationVar(&window, "window", 10*time.Second, "Rolling aggregation window for TUI")
	flag.StringVar(&metricsAddr, "metrics-addr", ":9090", "Prometheus /metrics listen address (empty to disable)")
	flag.StringVar(&snapshotOut, "snapshot-out", "", "Write completed L7 aggregate windows to a new JSONL file (disabled by default)")
	flag.BoolVar(&headless, "headless", false, "Disable TUI and emit plain text logs (auto-enabled without TTY)")
	flag.StringVar(&logLevel, "log-level", "info", "Log level: debug, info, warn, error")
	flag.Parse()

	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "l4" && mode != "l7" {
		fmt.Fprintf(os.Stderr, "invalid --mode %q (expected l4 or l7)\n", mode)
		os.Exit(2)
	}

	if snapshotOut != "" {
		if err := checkSnapshotOptions(mode, window); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	useTUI := !headless && mode == "l7" && isTerminal(os.Stdout)

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: parseLogLevel(logLevel),
	}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var sslLibs []discovery.OpenSSLLib
	var tlsFlag uint8
	if enableTLS {
		var explicit []string
		if strings.TrimSpace(sslLibsFlag) != "" {
			explicit = strings.Split(sslLibsFlag, ",")
		}
		sslLibs = discovery.DiscoverOpenSSLLibs(explicit)
		if len(sslLibs) > 0 {
			tlsFlag = 1
		} else {
			slog.Warn("no OpenSSL libraries discovered; continuing with plaintext tracing only")
		}
	}

	loader, err := ebpf.NewLoader(
		ebpf.Config{
			FilterTgid:     uint32(filterPID),
			FilterCgroupID: filterCgroupID,
			MaxPayload:     ebpf.MaxPayloadSize,
			EnableTLS:      tlsFlag,
		},
		ebpf.WithOpenSSLLibs(sslLibs),
	)
	if err != nil {
		slog.Error("failed to initialize eBPF loader", "err", err)
		os.Exit(1)
	}

	resolver := discovery.NewServiceResolver()
	resolver.RegisterEndpoint(":3306", "mysql")
	resolver.RegisterEndpoint(":6379", "redis")

	reasm := stream.NewReassembler(stream.WithSlowSQLThreshold(slowSQL))
	var reasmMu sync.Mutex

	var snapshots *os.File
	options := []aggregator.Option{aggregator.WithWindowSeconds(int(window.Seconds()))}
	if snapshotOut != "" {
		snapshots, err = createSnapshotFile(snapshotOut)
		if err != nil {
			slog.Error("cannot create snapshot file", "err", err)
			_ = loader.Close()
			os.Exit(1)
		}
		options = append(options, aggregator.WithCompletedWindow())
	}
	agg := aggregator.New(options...)
	exp := exporter.New()
	provider := &runtimeProvider{
		agg:        agg,
		kernelInfo: readKernelRelease(),
		tlsLibs:    loader.AttachedTLSPaths(),
	}
	provider.setHealth(ebpf.Stats{}, stream.Stats{}, 0)

	if metricsAddr != "" {
		go func() {
			if mErr := exp.ListenAndServe(ctx, metricsAddr); mErr != nil {
				slog.Error("prometheus exporter stopped with error", "addr", metricsAddr, "err", mErr)
			}
		}()
	}

	eventsCh := make(chan ebpf.Event, 4096)
	readerErrCh := startReader(ctx, stop, loader.Run, eventsCh)

	// Periodically sync kernel probe_stats -> Prometheus & TUI health header.
	var statsWG sync.WaitGroup
	var snapshotErr error
	statsWG.Add(1)
	go func() {
		defer statsWG.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		// Start at the next whole second and skip a partial first window.
		nextEnd := time.Now().Truncate(time.Second).Add(time.Second).Add(window)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := time.Now()
				st, sErr := loader.ReadStats()
				if sErr != nil {
					agg.Expire(now)
					continue
				}
				reasmMu.Lock()
				rs := reasm.Stats()
				reasmMu.Unlock()
				cardOver := agg.CardinalityOverflows()
				exp.SyncKernelStats(st, rs.ActiveConns, cardOver)
				provider.setHealth(st, rs, cardOver)
				if snapshots != nil {
					end := now.Truncate(time.Second)
					if !end.Before(nextEnd) {
						// A delayed tick must not re-export an already expired bucket.
						if snapshotErr = writeWindow(snapshots, agg, end, st, rs); snapshotErr != nil {
							agg.Expire(now)
							stop()
							return
						}
						nextEnd = end.Add(window)
					}
				}
				// Expire after exporting so boundary jitter cannot evict the window being written.
				agg.Expire(now)
			}
		}
	}()

	var consumerWG sync.WaitGroup
	consumerWG.Add(1)
	go func() {
		defer consumerWG.Done()
		var lastTsNs uint64
		var eventCount uint64
		idleTimeoutNs := uint64(idleTimeout.Nanoseconds())

		for evt := range eventsCh {
			eventCount++
			if evt.TsNs > lastTsNs {
				lastTsNs = evt.TsNs
			}

			if mode == "l4" {
				if !useTUI && (evt.EventType == ebpf.EventConnOpen || evt.EventType == ebpf.EventConnClose) {
					src := formatAddrPort(evt.Tuple.SrcIP, evt.Tuple.SrcPort)
					dst := formatAddrPort(evt.Tuple.DstIP, evt.Tuple.DstPort)
					fmt.Printf("%s %-10s %-6s comm=%-16s tgid=%-6d fd=%-4d seq=%-6d cgroup=%-8d %s -> %s\n",
						time.Now().Format("15:04:05.000"),
						evt.EventType,
						evt.Tuple.Role,
						evt.Comm,
						evt.Tgid,
						evt.FD,
						evt.ConnSeq,
						evt.CgroupID,
						src,
						dst,
					)
				}
				continue
			}

			reasmMu.Lock()
			txns := reasm.Process(evt)
			if eventCount%1024 == 0 && lastTsNs > 0 {
				reasm.GC(lastTsNs, idleTimeoutNs)
			}
			reasmMu.Unlock()

			now := time.Now()
			for _, tx := range txns {
				localSvc := resolver.ResolveProcess(tx.CgroupID, tx.Tgid, tx.Comm)
				peerSvc := resolver.ResolvePeer(tx.Tuple.DstIP, tx.Tuple.DstPort)
				srcSvc, dstSvc := peerSvc, localSvc
				if tx.Tuple.Role == ebpf.RoleClient {
					srcSvc, dstSvc = localSvc, peerSvc
				}

				key := agg.Record(tx, srcSvc, dstSvc, now)
				exp.RecordTransaction(tx, key)

				if !useTUI {
					protoName := tx.Protocol.String()
					if tx.Protocol == protocol.ProtoHTTP1 && tx.IsTLS {
						protoName = "HTTPS"
					}
					tlsTag := "PLAIN"
					if tx.IsTLS {
						tlsTag = "TLS"
					}
					slowTag := ""
					if tx.IsSlow {
						slowTag = " [SLOW]"
					}
					txSrc := formatAddrPort(tx.Tuple.SrcIP, tx.Tuple.SrcPort)
					txDst := formatAddrPort(tx.Tuple.DstIP, tx.Tuple.DstPort)
					fmt.Printf("%s %-5s %-5s %-6s svc=%-16s %-7s %-32s status=%-3d lat=%.2fms%s %s -> %s\n",
						now.Format("15:04:05.000"),
						protoName,
						tlsTag,
						tx.Tuple.Role,
						dstSvc,
						tx.Method,
						tx.Endpoint,
						tx.StatusCode,
						float64(tx.LatencyNs)/1e6,
						slowTag,
						txSrc,
						txDst,
					)
				}
			}
		}
	}()

	if useTUI {
		if err := tui.Run(ctx, provider); err != nil {
			slog.Error("tui exited with error", "err", err)
		}
		stop()
	} else {
		slog.Info("mini-pixie eBPF tracer started (headless mode; Ctrl+C to stop)",
			"probe_pid", os.Getpid(),
			"mode", mode,
			"metrics_addr", metricsAddr,
			"filter_pid", filterPID,
			"filter_cgroup_id", filterCgroupID,
			"slow_sql", slowSQL,
			"tls_libs", loader.AttachedTLSPaths(),
		)
		<-ctx.Done()
	}

	// Wait for consumer/stats goroutines before reading final stats & closing links.
	readerErr := <-readerErrCh
	consumerWG.Wait()
	statsWG.Wait()
	if snapshots != nil {
		if closeErr := snapshots.Close(); snapshotErr == nil {
			snapshotErr = closeErr
		}
	}

	if stats, sErr := loader.ReadStats(); sErr != nil {
		slog.Warn("failed to read final probe_stats", "err", sErr)
	} else {
		reasmMu.Lock()
		rs := reasm.Stats()
		reasmMu.Unlock()
		slog.Info("final probe stats",
			"mode", mode,
			"events_emitted", stats.EventsEmitted,
			"ringbuf_drops", stats.RingbufDrops,
			"map_full_drops", stats.MapFullDrops,
			"truncated_events", stats.TruncatedEvents,
			"tls_suppressed", stats.TLSSuppressed,
			"parsed_txns", rs.ParsedTxns,
			"stream_overflows", rs.StreamOverflows,
			"unknown_conns", rs.UnknownConns,
			"cardinality_overflows", agg.CardinalityOverflows(),
		)
	}

	if cErr := loader.Close(); cErr != nil {
		slog.Error("failed to close eBPF loader cleanly", "err", cErr)
		os.Exit(1)
	}
	if snapshotErr != nil {
		slog.Error("could not save completed diagnostic windows", "err", snapshotErr)
		os.Exit(1)
	}
	if readerErr != nil {
		slog.Error("ringbuf reader exited with error", "err", readerErr)
		os.Exit(1)
	}
}
