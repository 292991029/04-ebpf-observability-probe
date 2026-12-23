package diagnosis

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestStreamAnalyzer_IncidentAndRecovery(t *testing.T) {
	sa := NewStreamAnalyzer()
	windows := demoRows(t, false)
	sawActive := false

	for _, w := range windows {
		if err := sa.Push(w); err != nil {
			t.Fatalf("Push failed: %v", err)
		}
		st := sa.Status()
		if st.ActiveIncidents > 0 {
			sawActive = true
			if st.Headline == "" {
				t.Fatalf("expected non-empty headline during active incident")
			}
		}
	}

	final := sa.Status()
	if !sawActive {
		t.Fatalf("expected to observe at least one active incident")
	}
	if final.ActiveIncidents != 0 || final.TotalIncidents != 1 || final.Windows != len(windows) {
		t.Fatalf("unexpected final status: %+v", final)
	}
}

func TestStreamAnalyzer_HeadlinePrioritizesActiveAndCapsHistory(t *testing.T) {
	sa := NewStreamAnalyzer()
	base := time.Unix(1_700_000_000, 0).UTC()
	rtA := Route{Service: "api", Protocol: "HTTP", Endpoint: "/a"}
	rtB := Route{Service: "api", Protocol: "HTTP", Endpoint: "/b"}

	push := func(idx int, p99A, p99B float64) {
		t.Helper()
		w := Window{
			Snapshot: Snapshot{
				WindowSec:  10,
				CapturedAt: base.Add(time.Duration(idx*10) * time.Second),
				Endpoints: []Endpoint{
					{Route: rtA, Sample: Sample{Count: 200, P99Ms: p99A}},
					{Route: rtB, Sample: Sample{Count: 200, P99Ms: p99B}},
				},
			},
			Synthetic: true,
		}
		if err := sa.Push(w); err != nil {
			t.Fatalf("Push(%d) failed: %v", idx, err)
		}
	}

	// Train baseline on both routes.
	for i := 0; i < TrainingWindows; i++ {
		push(i, 10, 10)
	}
	// Both routes spike for 2 windows -> both active.
	push(TrainingWindows, 80, 80)
	push(TrainingWindows+1, 80, 80)
	// Route B recovers for 2 windows while Route A remains alerting.
	push(TrainingWindows+2, 80, 10)
	push(TrainingWindows+3, 80, 10)

	st := sa.Status()
	if st.ActiveIncidents != 1 {
		t.Fatalf("ActiveIncidents = %d, want 1", st.ActiveIncidents)
	}
	if !strings.Contains(st.Headline, "/a") || strings.Contains(st.Headline, "确认恢复") {
		t.Fatalf("expected headline to prioritize active route /a over /b recovery, got %q", st.Headline)
	}

	// Trigger many alternating incidents/recoveries to verify history caps.
	seq := TrainingWindows + 4
	for i := 0; i < MaxOnlineHistory+50; i++ {
		push(seq, 80, 80)
		push(seq+1, 80, 80)
		push(seq+2, 80, 10)
		push(seq+3, 80, 10)
		seq += 4
	}
	sa.mu.RLock()
	evLen := len(sa.a.report.Events)
	qLen := len(sa.a.report.Quality)
	sa.mu.RUnlock()
	if evLen > MaxOnlineHistory || qLen > MaxOnlineHistory {
		t.Fatalf("history exceeded cap %d: events=%d quality=%d", MaxOnlineHistory, evLen, qLen)
	}

	// Verify companion edge tracking stays bounded at MaxOnlineEdges.
	edges := make([]Edge, MaxOnlineEdges+100)
	for i := range edges {
		edges[i] = Edge{
			Link:   Link{SrcService: "10.0.0." + strconv.Itoa(i), DstService: "api", Protocol: "HTTP"},
			Sample: Sample{Count: MinRequests, P99Ms: 10},
		}
	}
	err := sa.Push(Window{
		Snapshot: Snapshot{
			WindowSec:  10,
			CapturedAt: base.Add(time.Duration(seq*10) * time.Second),
			Edges:      edges,
		},
		Synthetic: true,
	})
	if err != nil {
		t.Fatalf("Push(edges) failed: %v", err)
	}
	sa.mu.RLock()
	edgeLen := len(sa.a.edges)
	sa.mu.RUnlock()
	if edgeLen > MaxOnlineEdges {
		t.Fatalf("edges exceeded cap %d: got %d", MaxOnlineEdges, edgeLen)
	}
}
