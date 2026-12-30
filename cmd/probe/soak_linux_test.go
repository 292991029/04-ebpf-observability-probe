//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
	"github.com/292991029/04-ebpf-observability-probe/internal/diagnosis"
)

// Each trial starts a fresh instance of the local test server and the probe.
// The workload generator never receives an address from the caller.
func TestProbeSoak(t *testing.T) {
	bin := os.Getenv("MINI_PIXIE_PROBE")
	if bin == "" || os.Getenv("MINI_PIXIE_SOAK") != "1" {
		t.Skip("opt in with make linux-soak inside a disposable VM")
	}
	for _, window := range []int{1, aggregator.DefaultWindowSec} {
		t.Run(fmt.Sprintf("%ds", window), func(t *testing.T) { runLoopback(t, bin, window, true) })
	}
}

func runLoadPhases(t *testing.T, window, pid int, target string, get func(string) string) int {
	t.Helper()
	sent := 0
	readRSS := func() int {
		v, err := strconv.Atoi(strings.Fields(processRSS(pid))[0])
		if err != nil {
			t.Fatal("cannot read probe RSS:", err)
		}
		return v
	}
	t.Logf("window=%ds initial_kib=%d", window, readRSS())
	phase := func(name string, routes, minRequests int, duration, interval time.Duration) {
		start := time.Now()
		next := start
		var samples []int
		n := 0
		for n < minRequests || time.Since(start) < duration {
			if !time.Now().Before(next) {
				samples = append(samples, readRSS())
				next = time.Now().Add(500 * time.Millisecond)
			}
			if routes > 0 {
				// The prefix keeps numeric suffixes distinct under HTTP normalization.
				if get(target+"-route-"+strconv.Itoa(n%routes)) != "ok" {
					t.Fatalf("request %d in %s failed", n, name)
				}
				n++
			}
			if interval > 0 {
				time.Sleep(interval)
			}
		}
		last := readRSS()
		samples = append(samples, last)
		slices.Sort(samples)
		t.Logf("window=%ds phase=%s sec=%.2f requests=%d rss_samples=%d median_kib=%d peak_kib=%d end_kib=%d",
			window, name, time.Since(start).Seconds(), n, len(samples), samples[len(samples)/2], samples[len(samples)-1], last)
		sent += n
	}
	phase("warm", 32, 128, 3*time.Second, 10*time.Millisecond)
	phase("fill", aggregator.MaxEndpointKeys, aggregator.MaxEndpointKeys, 0, 0)
	phase("overflow", 4096, 4096, 0, 0)
	phase("steady", 128, 128, time.Minute, 10*time.Millisecond)
	// Wait for a complete empty window, allowing for a partial first window.
	drain := time.Duration(2*window+2) * time.Second
	phase("idle", 0, 0, drain, 100*time.Millisecond)
	phase("recovery", 32, 128, 3*time.Second, 10*time.Millisecond)
	time.Sleep(time.Duration(window+2) * time.Second)
	return sent
}

func checkLoadCounts(t *testing.T, path string, window, sent int, log string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader := bufio.NewScanner(f)
	reader.Buffer(make([]byte, 65536), 16<<20)
	var jsonTotal, folded uint64
	var windows, gaps int
	var previous time.Time
	var active, empty, recovered bool
	for reader.Scan() {
		var w diagnosis.Window
		if err := json.Unmarshal(reader.Bytes(), &w); err != nil {
			t.Fatal(err)
		}
		s := w.Snapshot
		windows++
		if !previous.IsZero() && s.CapturedAt.Sub(previous) != time.Duration(window)*time.Second {
			gaps++
		}
		previous = s.CapturedAt
		if len(s.Endpoints) > aggregator.MaxEndpointKeys+1 {
			t.Fatal("endpoint series exceeded cap")
		}
		if len(s.Endpoints) == 0 && active {
			empty = true
		}
		for _, ep := range s.Endpoints {
			active = true
			if empty && ep.Endpoint == "/smoke-route-0" {
				recovered = true
			}
			jsonTotal += ep.Count
			if ep.Endpoint == aggregator.OverflowEndpoint {
				folded += ep.Count
			}
		}
	}
	if err := reader.Err(); err != nil {
		t.Fatal(err)
	}
	stats := map[string]uint64{}
	for _, field := range strings.Fields(log) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			stats[k] = n
		}
	}
	for _, k := range []string{"events_emitted", "parsed_txns", "ringbuf_drops", "map_full_drops", "stream_overflows", "cardinality_overflows", "truncated_events"} {
		if _, ok := stats[k]; !ok {
			t.Fatalf("no final counter %s", k)
		}
	}
	parsed := stats["parsed_txns"]
	gap := int64(sent) - int64(parsed)
	t.Logf("window=%ds sent=%d parsed=%d gap_pct=%.5f jsonl=%d folded=%d windows=%d gaps=%d idle=%t recovered=%t",
		window, sent, parsed, 100*float64(gap)/float64(sent), jsonTotal, folded, windows, gaps, empty, recovered)
	if gap != 0 || jsonTotal != parsed || gaps != 0 || folded != 4096-aggregator.MaxEndpointKeys || folded != stats["cardinality_overflows"] || !empty || !recovered {
		t.Errorf("request accounting, window continuity or idle/recovery check failed")
	}
	if stats["ringbuf_drops"]|stats["map_full_drops"]|stats["stream_overflows"]|stats["truncated_events"] != 0 {
		t.Errorf("kernel or stream loss recorded")
	}
}
