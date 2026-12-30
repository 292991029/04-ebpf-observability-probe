package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
	"github.com/292991029/04-ebpf-observability-probe/internal/diagnosis"
	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
	"github.com/292991029/04-ebpf-observability-probe/internal/stream"
)

func TestSnapshotOptionsAndExclusiveCreate(t *testing.T) {
	for _, d := range []time.Duration{0, time.Millisecond, 1500 * time.Millisecond, 301 * time.Second} {
		if checkSnapshotOptions("l7", d) == nil {
			t.Fatalf("accepted window %v", d)
		}
	}
	if checkSnapshotOptions("l4", time.Second) == nil || checkSnapshotOptions("l7", 300*time.Second) != nil {
		t.Fatal("unexpected mode or window validation")
	}
	path := filepath.Join(t.TempDir(), "run.jsonl")
	file, err := createSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.WriteString("existing"); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = createSnapshotFile(path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected existing file error, got %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "existing" {
		t.Fatalf("output was overwritten: %q %v", data, err)
	}
}

func TestDiagnosticJSONL(t *testing.T) {
	a := aggregator.New(aggregator.WithWindowSeconds(2), aggregator.WithCompletedWindow())
	start := time.Unix(1000, 0)
	for _, proto := range []protocol.Protocol{protocol.ProtoMySQL, protocol.ProtoRedis} {
		a.Record(protocol.Transaction{Protocol: proto, Endpoint: "sensitiveLabel", IsSlow: true, Method: "sensitiveMethod", LatencyNs: 1000000}, "client", "db", start)
	}
	a.Record(protocol.Transaction{Protocol: protocol.ProtoHTTP1, Endpoint: "/health", LatencyNs: 1000000}, "client", "app", start.Add(time.Second))
	a.Record(protocol.Transaction{Protocol: protocol.ProtoHTTP1, Endpoint: "/later"}, "client", "app", start.Add(2*time.Second))
	var b bytes.Buffer
	end := start.Add(2 * time.Second)
	if err := writeWindow(&b, a, end, ebpf.Stats{RingbufDrops: 3, MapFullDrops: 2}, stream.Stats{StreamOverflows: 4}); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"RecentTxns", "HotKeys", "SlowItems", "sensitive", "/later"} {
		if strings.Contains(b.String(), token) {
			t.Errorf("unexpected %q in snapshot", token)
		}
	}
	if !strings.HasSuffix(b.String(), "\n") || !strings.Contains(b.String(), "/health") {
		t.Fatalf("expected a complete line with HTTP endpoint: %s", b.String())
	}
	var frame diagnosis.Window
	if err := json.Unmarshal(b.Bytes(), &frame); err != nil {
		t.Fatal(err)
	}
	s := frame.Snapshot
	if !s.CapturedAt.Equal(end) || s.WindowSec != 2 || len(s.Endpoints) != 3 || len(s.Edges) != 3 || frame.RingbufDrops != 3 || frame.MapFullDrops != 2 || frame.StreamOverflows != 4 || frame.Synthetic {
		t.Fatalf("bad diagnostic frame: %+v", frame)
	}
}
