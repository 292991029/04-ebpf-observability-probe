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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
	"github.com/292991029/04-ebpf-observability-probe/internal/diagnosis"
	"github.com/292991029/04-ebpf-observability-probe/internal/discovery"
	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/exporter"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
	"github.com/292991029/04-ebpf-observability-probe/internal/stream"
	"github.com/292991029/04-ebpf-observability-probe/internal/tui"
)

type kernelClock struct {
	kernelNs uint64
	wall     time.Time
}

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

func (p *runtimeProvider) setHealth(st ebpf.Stats, rs stream.Stats, cardOverflows uint64, diagSt diagnosis.OnlineStatus) {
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
		ActiveIncidents: diagSt.ActiveIncidents,
		LatestAlert:     diagSt.Headline,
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
		workers        int
		seedExisting   bool
		dedupSameHost  bool
		redactLogs     bool
		headless       bool
		logLevel       string
	)
	defaultWorkers := runtime.GOMAXPROCS(0)
	if defaultWorkers < 1 {
		defaultWorkers = 1
	} else if defaultWorkers > 4 {
		defaultWorkers = 4
	}
	flag.UintVar(&filterPID, "pid", 0, "Only trace a specific TGID/PID (0 = all)")
	flag.Uint64Var(&filterCgroupID, "cgroup-id", 0, "Only trace a specific cgroup v2 ID (0 = all)")
	flag.StringVar(&mode, "mode", "l7", "Output mode: l7 (default) or l4 (connection lifecycle)")
	flag.BoolVar(&enableTLS, "enable-tls", true, "Attach OpenSSL uprobes for HTTPS plaintext capture")
	flag.StringVar(&sslLibsFlag, "ssl-lib", "", "Comma-separated explicit libssl.so paths (optional)")
	flag.DurationVar(&slowSQL, "slow-sql", 50*time.Millisecond, "MySQL slow query threshold")
	flag.DurationVar(&idleTimeout, "idle-timeout", 60*time.Second, "Idle connection GC timeout in l7 mode")
	flag.DurationVar(&window, "window", 10*time.Second, "Rolling aggregation window for TUI")
	flag.StringVar(&metricsAddr, "metrics-addr", "127.0.0.1:9090", "Prometheus /metrics listen address (loopback default; empty to disable)")
	flag.StringVar(&snapshotOut, "snapshot-out", "", "Write completed L7 aggregate windows to a new JSONL file (disabled by default)")
	flag.IntVar(&workers, "workers", defaultWorkers, "Number of sharded L7 parser worker goroutines (1-16)")
	flag.BoolVar(&seedExisting, "seed-existing", true, "Seed pre-existing ESTABLISHED TCP sockets from /proc on startup")
	flag.BoolVar(&dedupSameHost, "dedup-same-host", false, "Suppress mirrored client-side HTTP/L7 transactions when local server side is observed")
	flag.BoolVar(&redactLogs, "redact-logs", false, "Suppress per-request plaintext lines in headless stdout mode")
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

	seededConns := 0
	if seedExisting {
		existing := discovery.DiscoverExistingConns(uint32(filterPID), filterCgroupID, uint32(os.Getpid()))
		seededConns = loader.SeedExistingConns(existing)
	}

	resolver := discovery.NewServiceResolver()
	resolver.RegisterEndpoint(":3306", "mysql")
	resolver.RegisterEndpoint(":6379", "redis")

	reasm := stream.NewShardedReassembler(workers, stream.WithSlowSQLThreshold(slowSQL))
	var dedup *stream.SameHostDedup
	if dedupSameHost {
		dedup = stream.NewSameHostDedup(5 * time.Second)
	}

	var snapshots *os.File
	options := []aggregator.Option{aggregator.WithWindowSeconds(int(window.Seconds()))}
	if mode == "l7" && window >= time.Second && window <= 300*time.Second && window%time.Second == 0 {
		options = append(options, aggregator.WithCompletedWindow())
	}
	if snapshotOut != "" {
		snapshots, err = createSnapshotFile(snapshotOut)
		if err != nil {
			slog.Error("cannot create snapshot file", "err", err)
			_ = loader.Close()
			os.Exit(1)
		}
	}
	agg := aggregator.New(options...)
	exp := exporter.New()
	var onlineDiag *diagnosis.StreamAnalyzer
	if mode == "l7" && window >= time.Second && window <= 300*time.Second && window%time.Second == 0 {
		onlineDiag = diagnosis.NewStreamAnalyzer()
	}
	provider := &runtimeProvider{
		agg:        agg,
		kernelInfo: readKernelRelease(),
		tlsLibs:    loader.AttachedTLSPaths(),
	}
	provider.setHealth(ebpf.Stats{}, stream.Stats{}, 0, diagnosis.OnlineStatus{})
	exp.SetStatusProvider(func() any {
		st, _ := loader.ReadStats()
		rs := reasm.Stats()
		var diagSt diagnosis.OnlineStatus
		if onlineDiag != nil {
			diagSt = onlineDiag.Status()
		}
		return map[string]any{
			"kernel":                provider.kernelInfo,
			"mode":                  mode,
			"workers":               reasm.NumShards(),
			"seeded_conns":          seededConns,
			"tls_enabled":           tlsFlag != 0,
			"attached_tls_libs":     provider.tlsLibs,
			"dedup_same_host":       dedupSameHost,
			"redact_logs":           redactLogs,
			"kernel_stats":          st,
			"stream_stats":          rs,
			"cardinality_overflows": agg.CardinalityOverflows(),
			"online_diagnosis": map[string]any{
				"windows":          diagSt.Windows,
				"ready":            diagSt.Ready,
				"active_incidents": diagSt.ActiveIncidents,
				"total_incidents":  diagSt.TotalIncidents,
				"headline":         diagSt.Headline,
			},
		}
	})

	var metricsWG sync.WaitGroup
	var metricsErr error
	if metricsAddr != "" {
		metricsWG.Add(1)
		go func() {
			defer metricsWG.Done()
			if mErr := exp.ListenAndServe(ctx, metricsAddr); mErr != nil {
				slog.Error("prometheus exporter stopped with error", "addr", metricsAddr, "err", mErr)
				if ctx.Err() == nil {
					metricsErr = mErr
					stop()
				}
			}
		}()
	}

	eventsCh := make(chan ebpf.Event, 4096)
	readerErrCh := startReader(ctx, stop, loader.Run, eventsCh)
	var lastKernelClock atomic.Pointer[kernelClock]
	idleTimeoutNs := uint64(idleTimeout.Nanoseconds())

	// Periodically sync kernel probe_stats -> Prometheus & TUI health header.
	var statsWG sync.WaitGroup
	var snapshotErr error
	statsWG.Add(1)
	go func() {
		defer statsWG.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var gcTick uint64
		// Start at the next whole second and skip a partial first window.
		nextEnd := time.Now().Truncate(time.Second).Add(time.Second).Add(window)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := time.Now()
				gcTick++
				if mode == "l7" && gcTick%10 == 0 {
					if cur := lastKernelClock.Load(); cur != nil {
						if elapsed := now.Sub(cur.wall); elapsed >= 0 {
							reasm.GC(cur.kernelNs+uint64(elapsed.Nanoseconds()), idleTimeoutNs)
						}
					}
				}
				st, sErr := loader.ReadStats()
				if sErr != nil {
					agg.Expire(now)
					continue
				}
				rs := reasm.Stats()
				cardOver := agg.CardinalityOverflows()
				var diagSt diagnosis.OnlineStatus
				if onlineDiag != nil {
					diagSt = onlineDiag.Status()
				}
				exp.SyncKernelStats(st, rs.ActiveConns, cardOver)
				exp.SetActiveIncidents(diagSt.ActiveIncidents)
				provider.setHealth(st, rs, cardOver, diagSt)
				if snapshots != nil || onlineDiag != nil {
					end := now.Truncate(time.Second)
					if !end.Before(nextEnd) {
						// A delayed tick must not re-export an already expired bucket.
						frame, win := buildWindow(agg, end, st, rs)
						if onlineDiag != nil {
							if dErr := onlineDiag.Push(win); dErr != nil {
								slog.Debug("online diagnosis skipped window", "err", dErr)
							} else {
								diagSt = onlineDiag.Status()
								exp.SetActiveIncidents(diagSt.ActiveIncidents)
								provider.setHealth(st, rs, cardOver, diagSt)
							}
						}
						if snapshots != nil {
							if snapshotErr = writeWindowFrame(snapshots, frame); snapshotErr != nil {
								agg.Expire(now)
								stop()
								return
							}
						}
						nextEnd = end.Add(window)
					}
				}
				// Expire after exporting so boundary jitter cannot evict the window being written.
				agg.Expire(now)
			}
		}
	}()

	numShards := reasm.NumShards()
	shardChs := make([]chan ebpf.Event, numShards)
	for i := 0; i < numShards; i++ {
		shardChs[i] = make(chan ebpf.Event, 1024)
	}

	var workersWG sync.WaitGroup
	var printMu sync.Mutex
	for shardIdx := 0; shardIdx < numShards; shardIdx++ {
		workersWG.Add(1)
		go func(idx int, ch <-chan ebpf.Event) {
			defer workersWG.Done()
			var lastTsNs uint64
			var localEvents uint64
			for evt := range ch {
				localEvents++
				if evt.TsNs > lastTsNs {
					lastTsNs = evt.TsNs
				}

				txns := reasm.ProcessShard(idx, evt)
				if localEvents%1024 == 0 && lastTsNs > 0 {
					reasm.GCShard(idx, lastTsNs, idleTimeoutNs)
				}

				now := time.Now()
				for _, tx := range txns {
					if dedup != nil {
						if tx.Tuple.Role == ebpf.RoleServer {
							dedup.ObserveServer(tx.Tuple, now)
						} else if tx.Tuple.Role == ebpf.RoleClient && dedup.IsMirroredClient(tx.Tuple, now) {
							continue
						}
					}

					localSvc := resolver.ResolveProcess(tx.CgroupID, tx.Tgid, tx.Comm)
					var srcSvc, dstSvc string
					if tx.Tuple.Role == ebpf.RoleClient {
						peerSvc := resolver.ResolvePeer(tx.Tuple.DstIP, tx.Tuple.DstPort)
						srcSvc, dstSvc = localSvc, peerSvc
					} else {
						// Avoid embedding ephemeral client source ports into EdgeKey.SrcService.
						peerSvc := resolver.ResolveClientPeer(tx.Tuple.DstIP)
						srcSvc, dstSvc = peerSvc, localSvc
					}

					key := agg.Record(tx, srcSvc, dstSvc, now)
					exp.RecordTransaction(tx, key)

					if !useTUI && !redactLogs {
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
						printMu.Lock()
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
						printMu.Unlock()
					}
				}
			}
		}(shardIdx, shardChs[shardIdx])
	}

	var consumerWG sync.WaitGroup
	consumerWG.Add(1)
	go func() {
		defer consumerWG.Done()
		defer func() {
			for _, ch := range shardChs {
				close(ch)
			}
		}()

		for evt := range eventsCh {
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

			if evt.TsNs > 0 {
				cur := lastKernelClock.Load()
				if cur == nil || (evt.TsNs > cur.kernelNs && evt.TsNs-cur.kernelNs >= uint64(time.Second)) {
					lastKernelClock.Store(&kernelClock{kernelNs: evt.TsNs, wall: time.Now()})
				}
			}

			shardChs[reasm.ShardFor(evt)] <- evt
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
			"workers", numShards,
			"seeded_conns", seededConns,
			"dedup_same_host", dedupSameHost,
			"metrics_addr", metricsAddr,
			"filter_pid", filterPID,
			"filter_cgroup_id", filterCgroupID,
			"slow_sql", slowSQL,
			"tls_libs", loader.AttachedTLSPaths(),
		)
		<-ctx.Done()
	}

	// Wait for consumer/workers/stats/metrics goroutines before reading final stats & closing links.
	readerErr := <-readerErrCh
	consumerWG.Wait()
	workersWG.Wait()
	statsWG.Wait()
	metricsWG.Wait()
	if snapshots != nil {
		if closeErr := snapshots.Close(); snapshotErr == nil {
			snapshotErr = closeErr
		}
	}

	if stats, sErr := loader.ReadStats(); sErr != nil {
		slog.Warn("failed to read final probe_stats", "err", sErr)
	} else {
		rs := reasm.Stats()
		slog.Info("final probe stats",
			"mode", mode,
			"seeded_conns", seededConns,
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
	if metricsErr != nil {
		slog.Error("prometheus exporter failed", "err", metricsErr)
		os.Exit(1)
	}
	if readerErr != nil {
		slog.Error("ringbuf reader exited with error", "err", readerErr)
		os.Exit(1)
	}
}
