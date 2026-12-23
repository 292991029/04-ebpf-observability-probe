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

	"github.com/mini-pixie/ebpf-observability-probe/internal/ebpf"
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
		logLevel       string
	)
	flag.UintVar(&filterPID, "pid", 0, "Only trace a specific TGID/PID (0 = all)")
	flag.Uint64Var(&filterCgroupID, "cgroup-id", 0, "Only trace a specific cgroup v2 ID (0 = all)")
	flag.StringVar(&logLevel, "log-level", "info", "Log level: debug, info, warn, error")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: parseLogLevel(logLevel),
	}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	loader, err := ebpf.NewLoader(ebpf.Config{
		FilterTgid:     uint32(filterPID),
		FilterCgroupID: filterCgroupID,
		MaxPayload:     ebpf.MaxPayloadSize,
	})
	if err != nil {
		slog.Error("failed to initialize eBPF loader", "err", err)
		os.Exit(1)
	}
	defer func() {
		if stats, sErr := loader.ReadStats(); sErr != nil {
			slog.Warn("failed to read final probe_stats", "err", sErr)
		} else {
			slog.Info("final probe stats",
				"events_emitted", stats.EventsEmitted,
				"ringbuf_drops", stats.RingbufDrops,
				"map_full_drops", stats.MapFullDrops,
				"truncated_events", stats.TruncatedEvents,
				"tls_suppressed", stats.TLSSuppressed,
			)
		}
		if cErr := loader.Close(); cErr != nil {
			slog.Error("failed to close eBPF loader cleanly", "err", cErr)
		}
	}()

	slog.Info("Phase 1 L4 TCP connection tracer started (Ctrl+C to stop)",
		"filter_pid", filterPID,
		"filter_cgroup_id", filterCgroupID,
	)

	eventsCh := make(chan ebpf.Event, 4096)
	errCh := make(chan error, 1)
	go func() {
		errCh <- loader.Run(ctx, eventsCh)
		close(eventsCh)
	}()

	for evt := range eventsCh {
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

	if err := <-errCh; err != nil {
		slog.Error("ringbuf reader exited with error", "err", err)
		os.Exit(1)
	}
}
