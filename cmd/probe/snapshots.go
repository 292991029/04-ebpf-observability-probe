package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/mini-pixie/ebpf-observability-probe/internal/aggregator"
	"github.com/mini-pixie/ebpf-observability-probe/internal/diagnosis"
	"github.com/mini-pixie/ebpf-observability-probe/internal/ebpf"
	"github.com/mini-pixie/ebpf-observability-probe/internal/stream"
)

// Export an allowlist. In particular, the TUI's recent transactions, hot keys
// and slow items must never get serialized as part of a diagnostic window.
type windowSummary struct {
	WindowSec            int
	CapturedAt           time.Time
	Endpoints            []aggregator.EndpointStat
	Edges                []aggregator.EdgeStat
	CardinalityOverflows uint64
}

func checkSnapshotOptions(mode string, window time.Duration) error {
	if mode != "l7" || window < time.Second || window > 300*time.Second || window%time.Second != 0 {
		return errors.New("--snapshot-out requires --mode l7 and a whole number of seconds for --window (1s to 300s)")
	}
	return nil
}

func createSnapshotFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_EXCL|os.O_CREATE, 0600)
}

func writeWindow(w io.Writer, agg *aggregator.Aggregator, end time.Time, st ebpf.Stats, rs stream.Stats) error {
	// A bucket is labelled by its starting second. Exclude the new second.
	s := agg.Snapshot(end.Add(-time.Nanosecond))
	for i := range s.Endpoints {
		ep := &s.Endpoints[i]
		// Normalized SQL and Redis labels can still contain table names or
		// parts of keys. Retain a stable identifier for matching over time.
		if ep.Protocol == "REDIS" || ep.Protocol == "MYSQL" {
			id := sha256.Sum256([]byte(ep.Endpoint))
			ep.Endpoint = fmt.Sprintf("%s-%x", ep.Protocol, id[:8])
		}
	}
	return json.NewEncoder(w).Encode(diagnosis.Frame[windowSummary]{
		Snapshot: windowSummary{
			WindowSec: s.WindowSec, CapturedAt: end.UTC(),
			Endpoints: s.Endpoints, Edges: s.Edges, CardinalityOverflows: s.CardinalityOverflows,
		},
		RingbufDrops: st.RingbufDrops, MapFullDrops: st.MapFullDrops, StreamOverflows: rs.StreamOverflows,
	})
}
