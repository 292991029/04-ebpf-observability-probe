package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
)

func TestRealAggregatorAcrossIdleAndRecovery(t *testing.T) {
	// Two consecutive rounds exercise the same aggregator, including the
	// cumulative overflow counter and ring wrap at each window boundary.
	for _, limit := range []int{3, 8, 12} {
		c, err := runCase(8, 2, limit, 2, 2)
		if err != nil {
			t.Fatal(err)
		}
		want := uint64((4*8 + 256) * 2 * 2 * 2)
		folded := uint64(max(8-limit, 0) * 4 * 2 * 2 * 2)
		if c.Requests != want || c.Observed != want || c.Gap != 0 || c.Folded != folded || c.VirtualSeconds != 32 ||
			c.RecoveredRounds != 2 || c.SampledPeakBytes == 0 || len(c.Stages) != 8 {
			t.Fatalf("limit=%d %+v", limit, c)
		}
		for i, s := range c.Stages {
			if s.EdgeObserved != s.Requests || s.Gap != 0 || s.AfterGCBytes == 0 {
				t.Fatalf("stage %d %+v", i, s)
			}
			if i%4 == 2 && (s.Requests != 0 || s.LastSeries != 0 || s.RequestsPerSec != 0) {
				t.Fatalf("idle %+v", s)
			}
		}
	}
}

func TestIndependentWindowChecks(t *testing.T) {
	paths := map[string]int{"a": 0, "b": 1}
	sample := func() aggregator.Snapshot {
		return aggregator.Snapshot{WindowSec: 1, CardinalityOverflows: 6,
			Endpoints: []aggregator.EndpointStat{
				{Endpoint: "a", Count: 1}, {Endpoint: aggregator.OverflowEndpoint, Count: 1},
			},
			Edges: []aggregator.EdgeStat{{Count: 2}},
		}
	}
	checkWindow := func(s aggregator.Snapshot, st *stage) error {
		return check(s, phases[1], paths, 1, 1, 5, st)
	}
	var st stage
	if err := checkWindow(sample(), &st); err != nil || st.Gap != 0 || st.Folded != 1 || st.Observed != 2 {
		t.Fatalf("folded request: %+v %v", st, err)
	}
	for name, mutate := range map[string]func(*aggregator.Snapshot){
		"lost":       func(s *aggregator.Snapshot) { s.Endpoints[0].Count-- },
		"duplicated": func(s *aggregator.Snapshot) { s.Endpoints[0].Count++ },
		"edge":       func(s *aggregator.Snapshot) { s.Edges[0].Count-- },
		"counter":    func(s *aggregator.Snapshot) { s.CardinalityOverflows-- },
		"label":      func(s *aggregator.Snapshot) { s.Endpoints[0].Endpoint = "b" },
		"fold":       func(s *aggregator.Snapshot) { s.Endpoints[0].Count++; s.Endpoints[1].Count-- },
	} {
		t.Run(name, func(t *testing.T) {
			row := sample()
			mutate(&row)
			var bad stage
			if checkWindow(row, &bad) == nil {
				t.Fatalf("accepted incorrect snapshot %+v", row)
			}
			if (name == "lost" || name == "duplicated") && bad.Gap != 1 {
				t.Fatalf("gap=%d", bad.Gap)
			}
		})
	}
}

func TestRecordedMatrix(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", "examples", "seriesbench", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var m matrix
	if err := json.Unmarshal(read("results.json"), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Cases) != 9 || m.Rounds < 2 || m.Limit != aggregator.MaxEndpointKeys || m.WindowsPerPhase < 1 || m.ElapsedNS <= 0 {
		t.Fatal("incomplete matrix")
	}
	seen := map[[2]int]bool{}
	for _, c := range m.Cases {
		seen[[2]int{c.Endpoints, c.WindowSec}] = true
		span := m.WindowsPerPhase * m.Rounds * c.WindowSec
		want := uint64(4*c.Endpoints+256) * uint64(span)
		folded := uint64(4*max(0, c.Endpoints-m.Limit)) * uint64(span)
		if c.VirtualSeconds != 4*span || c.Requests != want || c.Observed != want || c.Folded != folded || c.Gap != 0 || c.RecoveredRounds != m.Rounds || len(c.Stages) != 4*m.Rounds {
			t.Fatalf("invalid sample %+v", c)
		}
		var recorded uint64
		for i, s := range c.Stages {
			// A short idle Expire/Snapshot can be below the system timer's resolution.
			if s.Name != phases[i%4].name || s.Round != i/4+1 || s.Observed != s.Requests || s.EdgeObserved != s.Requests ||
				s.Gap != 0 || s.SampledPeakBytes == 0 || s.AfterGCBytes == 0 || s.WorkNS < 0 || (s.Requests > 0 && s.WorkNS == 0) {
				t.Fatalf("invalid stage %+v", s)
			}
			recorded += s.Observed
		}
		if recorded != want {
			t.Fatalf("stage sum %d != %d", recorded, want)
		}
	}
	for _, n := range []int{32, 2048, 4096} {
		for _, s := range []int{1, 10, 60} {
			if !seen[[2]int{n, s}] {
				t.Fatalf("missing matrix row %d/%d", n, s)
			}
		}
	}
	var out bytes.Buffer
	if err := m.render(&out); err != nil {
		t.Fatal(err)
	}
	lf := func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")) }
	if !bytes.Equal(lf(out.Bytes()), lf(read("report.html"))) {
		t.Fatal("HTML differs from raw measurements")
	}
}

func TestInvalidFlagsAndExistingFiles(t *testing.T) {
	for _, args := range [][]string{{"--windows", "0"}, {"--limit", "-1"}, {"--rounds", "101"}, {"--json", "same", "--html", "same"}, {"unexpected"}} {
		if err := run(args, io.Discard, io.Discard); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	path := filepath.Join(t.TempDir(), "measurements")
	if err := writeNew(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(path, []byte("second")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected existing file error: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil || string(body) != "first" {
		t.Fatalf("output changed %q %v", body, err)
	}
}
