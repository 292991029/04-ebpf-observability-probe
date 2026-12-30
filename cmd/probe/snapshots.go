package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
	"github.com/292991029/04-ebpf-observability-probe/internal/diagnosis"
	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/stream"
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

func buildWindow(agg *aggregator.Aggregator, end time.Time, st ebpf.Stats, rs stream.Stats) (diagnosis.Frame[windowSummary], diagnosis.Window) {
	// A bucket is labelled by its starting second. Exclude the new second.
	s := agg.Snapshot(end.Add(-time.Nanosecond))
	diagEps := make([]diagnosis.Endpoint, len(s.Endpoints))
	for i := range s.Endpoints {
		ep := &s.Endpoints[i]
		// Normalized SQL and Redis labels can still contain table names or
		// parts of keys. Retain a stable identifier for matching over time.
		if ep.Protocol == "REDIS" || ep.Protocol == "MYSQL" {
			id := sha256.Sum256([]byte(ep.Endpoint))
			ep.Endpoint = fmt.Sprintf("%s-%x", ep.Protocol, id[:8])
		}
		diagEps[i] = diagnosis.Endpoint{
			Route:  diagnosis.Route{Service: ep.Service, Protocol: ep.Protocol, Endpoint: ep.Endpoint},
			Sample: diagnosis.Sample{Count: ep.Count, Errors: ep.Errors, P99Ms: ep.P99Ms},
		}
	}
	diagEdges := make([]diagnosis.Edge, len(s.Edges))
	for i, e := range s.Edges {
		diagEdges[i] = diagnosis.Edge{
			Link:   diagnosis.Link{SrcService: e.SrcService, DstService: e.DstService, Protocol: e.Protocol},
			Sample: diagnosis.Sample{Count: e.Count, Errors: e.Errors, P99Ms: e.P99Ms},
		}
	}
	utcEnd := end.UTC()
	frame := diagnosis.Frame[windowSummary]{
		Snapshot: windowSummary{
			WindowSec: s.WindowSec, CapturedAt: utcEnd,
			Endpoints: s.Endpoints, Edges: s.Edges, CardinalityOverflows: s.CardinalityOverflows,
		},
		RingbufDrops: st.RingbufDrops, MapFullDrops: st.MapFullDrops, StreamOverflows: rs.StreamOverflows,
	}
	win := diagnosis.Window{
		Snapshot: diagnosis.Snapshot{
			WindowSec: s.WindowSec, CapturedAt: utcEnd,
			Endpoints: diagEps, Edges: diagEdges, CardinalityOverflows: s.CardinalityOverflows,
		},
		RingbufDrops: st.RingbufDrops, MapFullDrops: st.MapFullDrops, StreamOverflows: rs.StreamOverflows,
	}
	return frame, win
}

func writeWindowFrame(w io.Writer, frame diagnosis.Frame[windowSummary]) error {
	return json.NewEncoder(w).Encode(frame)
}

func writeWindow(w io.Writer, agg *aggregator.Aggregator, end time.Time, st ebpf.Stats, rs stream.Stats) error {
	frame, _ := buildWindow(agg, end, st, rs)
	return writeWindowFrame(w, frame)
}
