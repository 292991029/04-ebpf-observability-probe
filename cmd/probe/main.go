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
	"syscall"
	"time"

	"github.com/mini-pixie/ebpf-observability-probe/internal/discovery"
	"github.com/mini-pixie/ebpf-observability-probe/internal/ebpf"
	"github.com/mini-pixie/ebpf-observability-probe/internal/protocol"
	"github.com/mini-pixie/ebpf-observability-probe/internal/stream"
)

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

func main() {
	var (
		filterPID      uint
		filterCgroupID uint64
		mode           string
		enableTLS      bool
		sslLibsFlag    string
		slowSQL        time.Duration
		idleTimeout    time.Duration
		logLevel       string
	)
	flag.UintVar(&filterPID, "pid", 0, "Only trace a specific TGID/PID (0 = all)")
	flag.Uint64Var(&filterCgroupID, "cgroup-id", 0, "Only trace a specific cgroup v2 ID (0 = all)")
	flag.StringVar(&mode, "mode", "l7", "Output mode: l7 (default) or l4 (connection lifecycle)")
	flag.BoolVar(&enableTLS, "enable-tls", true, "Attach OpenSSL uprobes for HTTPS plaintext capture")
	flag.StringVar(&sslLibsFlag, "ssl-lib", "", "Comma-separated explicit libssl.so paths (optional)")
	flag.DurationVar(&slowSQL, "slow-sql", 50*time.Millisecond, "MySQL slow query threshold")
	flag.DurationVar(&idleTimeout, "idle-timeout", 60*time.Second, "Idle connection GC timeout in l7 mode")
	flag.StringVar(&logLevel, "log-level", "info", "Log level: debug, info, warn, error")
	flag.Parse()

	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "l4" && mode != "l7" {
		fmt.Fprintf(os.Stderr, "invalid --mode %q (expected l4 or l7)\n", mode)
		os.Exit(2)
	}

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
	reasm := stream.NewReassembler(stream.WithSlowSQLThreshold(slowSQL))
	defer func() {
		if stats, sErr := loader.ReadStats(); sErr != nil {
			slog.Warn("failed to read final probe_stats", "err", sErr)
		} else {
			rs := reasm.Stats()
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
				"active_conns", rs.ActiveConns,
			)
		}
		if cErr := loader.Close(); cErr != nil {
			slog.Error("failed to close eBPF loader cleanly", "err", cErr)
		}
	}()

	slog.Info("mini-pixie eBPF tracer started (Ctrl+C to stop)",
		"mode", mode,
		"filter_pid", filterPID,
		"filter_cgroup_id", filterCgroupID,
		"slow_sql", slowSQL,
		"idle_timeout", idleTimeout,
		"tls_libs", loader.AttachedTLSPaths(),
	)

	eventsCh := make(chan ebpf.Event, 4096)
	errCh := make(chan error, 1)
	go func() {
		errCh <- loader.Run(ctx, eventsCh)
		close(eventsCh)
	}()

	var lastTsNs uint64
	var eventCount uint64
	idleTimeoutNs := uint64(idleTimeout.Nanoseconds())

	for evt := range eventsCh {
		eventCount++
		if evt.TsNs > lastTsNs {
			lastTsNs = evt.TsNs
		}
		src := formatAddrPort(evt.Tuple.SrcIP, evt.Tuple.SrcPort)
		dst := formatAddrPort(evt.Tuple.DstIP, evt.Tuple.DstPort)

		if mode == "l4" {
			if evt.EventType == ebpf.EventConnOpen || evt.EventType == ebpf.EventConnClose {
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

		for _, tx := range reasm.Process(evt) {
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
			fmt.Printf("%s %-5s %-5s %-6s comm=%-16s %-7s %-32s status=%-3d lat=%.2fms%s %s -> %s\n",
				time.Now().Format("15:04:05.000"),
				protoName,
				tlsTag,
				tx.Tuple.Role,
				tx.Comm,
				tx.Method,
				tx.Endpoint,
				tx.StatusCode,
				float64(tx.LatencyNs)/1e6,
				slowTag,
				txSrc,
				txDst,
			)
		}

		if eventCount%1024 == 0 && lastTsNs > 0 {
			reasm.GC(lastTsNs, idleTimeoutNs)
		}
	}

	if err := <-errCh; err != nil {
		slog.Error("ringbuf reader exited with error", "err", err)
		os.Exit(1)
	}
}
