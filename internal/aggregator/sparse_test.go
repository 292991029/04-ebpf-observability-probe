package aggregator

import (
	"testing"
	"time"

	"github.com/HdrHistogram/hdrhistogram-go"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

func TestSparseAndDenseMatchReferenceHDR(t *testing.T) {
	for _, n := range []int{1, sparseLimit - 1, sparseLimit, sparseLimit + 1, 1024} {
		a := New(WithWindowSeconds(3))
		ref := hdrhistogram.New(MinLatencyUs, MaxLatencyUs, SigFigs)
		var errors uint64
		for sec, observations := range []int{n, 1, 3} {
			for i := 0; i < observations; i++ {
				ns := uint64(i*137791013 + sec*379713)
				if i == observations-1 && sec == 0 {
					ns = 99000000000
				}
				bad := i%7 == 0
				if bad {
					errors++
				}
				a.Record(protocol.Transaction{Protocol: protocol.ProtoHTTP1, Endpoint: "/slow", IsError: bad, LatencyNs: ns}, "web", "service", time.Unix(300+int64(sec), 0))
				if err := ref.RecordValue(clampLatencyUs(ns)); err != nil {
					t.Fatal(err)
				}
			}
		}
		s := a.Snapshot(time.Unix(302, 0))
		if len(s.Endpoints) != 1 || len(s.Edges) != 1 {
			t.Fatalf("n=%d: missing stats", n)
		}
		ep, edge := s.Endpoints[0], s.Edges[0]
		want := func(q float64) float64 { return float64(ref.ValueAtQuantile(q)) / 1000 }
		if ep.Count != uint64(ref.TotalCount()) || ep.Errors != errors || ep.P50Ms != want(50) || ep.P95Ms != want(95) || ep.P99Ms != want(99) ||
			ep.P50Ms != edge.P50Ms || ep.P95Ms != edge.P95Ms || ep.P99Ms != edge.P99Ms || ep.Count != edge.Count || ep.Errors != edge.Errors {
			t.Fatalf("n=%d: wrong endpoint/edge statistics %+v %+v", n, ep, edge)
		}
		for _, series := range a.endpoints {
			if (series.buckets[0].hist != nil) != (n > sparseLimit) {
				t.Fatalf("n=%d: unexpected representation", n)
			}
		}
	}
}

func TestExpireReleasesStorageAndPreservesLabelBudget(t *testing.T) {
	a := New(WithWindowSeconds(2), WithCompletedWindow(), WithMaxEndpoints(1))
	tx := protocol.Transaction{Protocol: protocol.ProtoHTTP1, Endpoint: "/known", LatencyNs: 10000}
	for i := 0; i < sparseLimit+1; i++ {
		a.Record(tx, "web", "service", time.Unix(12, 0))
	}
	a.Record(tx, "web", "service", time.Unix(13, 0))
	a.Expire(time.Unix(14, 0))
	if got := a.Snapshot(time.Unix(13, 0)); len(got.Endpoints) != 1 || got.Endpoints[0].Count != sparseLimit+2 {
		t.Fatal("lost completed window")
	}
	a.Expire(time.Unix(16, 0))
	checkEmpty := func(bs []bucket) {
		for _, b := range bs {
			if b.hist != nil || b.samples != nil || b.count != 0 {
				t.Fatal("expired samples retained")
			}
		}
	}
	for _, s := range a.endpoints {
		checkEmpty(s.buckets)
	}
	for _, s := range a.edges {
		checkEmpty(s.buckets)
	}
	if got := a.Record(tx, "web", "service", time.Unix(18, 0)); got.Endpoint != "/known" {
		t.Fatal("did not recover previous label")
	}
	tx.Endpoint = "/new"
	if got := a.Record(tx, "web", "service", time.Unix(18, 0)); got.Endpoint != OverflowEndpoint {
		t.Fatal("recycled exported label budget")
	}
}

func TestScratchIsolationAndBurstToQuiet(t *testing.T) {
	a := New(WithWindowSeconds(1))
	add := func(sec int64, name string, ns uint64) {
		a.Record(protocol.Transaction{Protocol: protocol.ProtoHTTP1, Endpoint: name, LatencyNs: ns}, "client", "service", time.Unix(sec, 0))
	}
	for i := 0; i < sparseLimit+1; i++ {
		add(0, "/one", 99999999)
	}
	add(1, "/one", 1000)
	add(1, "/two", 2000)
	s := a.Snapshot(time.Unix(1, 0))
	if len(s.Endpoints) != 2 || len(s.Edges) != 1 || s.Edges[0].Count != 2 {
		t.Fatal("stale series")
	}
	for _, e := range s.Endpoints {
		want := map[string]float64{"/one": .001, "/two": .002}[e.Endpoint]
		if e.P50Ms != want || e.P99Ms != want || e.Count != 1 {
			t.Fatalf("mixed histograms: %+v", e)
		}
	}
	for _, s := range a.endpoints {
		if s.buckets[0].hist != nil {
			t.Fatal("retained dense histogram")
		}
	}
}
