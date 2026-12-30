//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
	"github.com/292991029/04-ebpf-observability-probe/internal/diagnosis"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

func processRSS(pid int) string {
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			return strings.Join(strings.Fields(line)[1:], " ")
		}
	}
	return "unavailable"
}

// Bound the fixture independently of the machine's RAM. The number of series
// is contractual. Memory values are observations, not pass/fail thresholds.
func TestProbeSeriesBudget(t *testing.T) {
	if os.Getenv("MINI_PIXIE_PROBE") == "" {
		t.Skip("opt in with make linux-check")
	}
	const limit = 16
	a := aggregator.New(aggregator.WithMaxEndpoints(limit), aggregator.WithWindowSeconds(1))
	now := time.Unix(1000, 0)
	seen := 0
	for _, n := range []int{1, 16, 32, 4096} {
		for seen < n {
			tx := protocol.Transaction{Protocol: protocol.ProtoHTTP1, Endpoint: fmt.Sprintf("/route-%d", seen), LatencyNs: 1000000}
			a.Record(tx, "local", "fixture", now)
			seen++
		}
		s := a.Snapshot(now)
		if len(s.Endpoints) != min(n, limit+1) || s.CardinalityOverflows != uint64(max(0, n-limit)) {
			t.Fatalf("unexpected series count or overflow for %d labels", n)
		}
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		t.Logf("labels=%d series=%d overflow=%d heap=%d KiB RSS=%s", n, len(s.Endpoints), s.CardinalityOverflows, m.HeapAlloc/1024, processRSS(os.Getpid()))
		runtime.KeepAlive(a)
	}
}

// Only the loopback fixture runs in the target process. In particular, the
// HTTP client and Prometheus scrapes must not be counted a second time.
func TestProbeLoopback(t *testing.T) {
	bin := os.Getenv("MINI_PIXIE_PROBE")
	if bin == "" {
		t.Skip("opt in with make linux-check inside a disposable Linux VM")
	}
	if os.Getenv("MINI_PIXIE_FIXTURE") == "1" {
		f := os.NewFile(3, "loopback")
		l, err := net.FileListener(f)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		srv := http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "ok")
		})}
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); _ = srv.Close() }()
		if err := srv.Serve(l); err != http.ErrServerClosed {
			t.Fatal(err)
		}
		return
	}

	runLoopback(t, bin, 1, false)
}

func runLoopback(t *testing.T, bin string, window int, soak bool) {
	timeout := 40 * time.Second
	if soak {
		timeout = 15 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	listen := func() *net.TCPListener {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := listen()
	target := "http://" + l.Addr().String() + "/smoke"
	file, err := l.File()
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	fixture := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProbeLoopback$")
	fixture.ExtraFiles = []*os.File{file}
	fixture.Env = append(os.Environ(), "MINI_PIXIE_FIXTURE=1")
	fixture.Stderr = os.Stderr
	input, err := fixture.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = fixture.Start(); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	defer func() { _ = input.Close(); _ = fixture.Wait() }()

	m := listen()
	addr := m.Addr().String()
	_ = m.Close()
	out := filepath.Join(t.TempDir(), "windows.jsonl")
	probe := exec.CommandContext(ctx, bin, "--pid", strconv.Itoa(fixture.Process.Pid),
		"--headless", "--enable-tls=false", "--metrics-addr", addr, fmt.Sprintf("--window=%ds", window), "--snapshot-out", out)
	var log bytes.Buffer
	probe.Stderr = &log
	if err = probe.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var exitErr error
	go func() { exitErr = probe.Wait(); close(done) }()
	defer func() {
		select {
		case <-done:
		default:
			_ = probe.Process.Kill()
			<-done
		}
		t.Log(log.String())
	}()
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	get := func(url string) string {
		resp, err := client.Get(url)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 {
			return ""
		}
		return string(data)
	}
	wait := func(label string, check func() bool) {
		t.Helper()
		timeout := time.After(time.Duration(window+12) * time.Second)
		for !check() {
			select {
			case <-timeout:
				t.Fatalf("timeout waiting for %s", label)
			case <-done:
				t.Fatalf("probe quit during %s: %v", label, exitErr)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	rss := func() string { return processRSS(probe.Process.Pid) }

	base := "http://" + addr
	wait("health", func() bool { return get(base+"/healthz") == "ok\n" })
	wait("first complete window", func() bool { s, err := os.Stat(out); return err == nil && s.Size() > 0 })
	stopProbe := func() {
		t.Helper()
		if err := probe.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case <-time.After(5 * time.Second):
			t.Fatal("probe did not shut down after SIGTERM")
		case <-done:
			if exitErr != nil || !strings.Contains(log.String(), "final probe stats") {
				t.Fatalf("exit: %v", exitErr)
			}
		}
	}
	if soak {
		sent := runLoadPhases(t, window, probe.Process.Pid, target, get)
		stopProbe()
		checkLoadCounts(t, out, window, sent, log.String())
		return
	}
	idle := rss()
	const requests = 100
	for i := 0; i < requests; i++ {
		if get(target) != "ok" {
			t.Fatalf("fixture request %d failed", i)
		}
		if i == requests/2-1 {
			t.Logf("RSS idle=%s, after 50 requests=%s", idle, rss())
		}
	}
	wait("Prometheus count", func() bool {
		for _, line := range strings.Split(get(base+"/metrics"), "\n") {
			if strings.HasPrefix(line, "ebpf_probe_requests_total{") && strings.Contains(line, `endpoint="/smoke"`) &&
				strings.HasSuffix(line, "} "+strconv.Itoa(requests)) {
				return true
			}
		}
		return false
	})
	wait("JSONL count", func() bool {
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var count uint64
		for _, line := range bytes.SplitAfter(data, []byte("\n")) {
			if !bytes.HasSuffix(line, []byte("\n")) {
				continue
			}
			var w diagnosis.Window
			if err := json.Unmarshal(line, &w); err != nil {
				t.Fatal(err)
			}
			for _, ep := range w.Snapshot.Endpoints {
				if ep.Endpoint == "/smoke" {
					count += ep.Count
				}
			}
		}
		return count == requests
	})
	t.Logf("HTTP=%d Prometheus=%d JSONL=%d RSS after export=%s", requests, requests, requests, rss())
	stopProbe()
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report, err := diagnosis.Analyze(f)
	if err != nil {
		t.Fatal(err)
	}
	if report.Synthetic || len(report.Endpoints) != 1 || report.Endpoints[0].Route.Endpoint != "/smoke" {
		t.Fatalf("offline diagnosis did not recover the local fixture: %+v", report.Endpoints)
	}
	t.Logf("diagnosis: %d complete windows, %s", report.Windows, report.Status())
}
