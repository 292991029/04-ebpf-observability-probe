package aggregator

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

func TestIdleEndpointSkipsScratchHistogram(t *testing.T) {
	var buckets [1]bucket
	New().recordBucket(buckets[:], 0, 1000, false)
	var scratch histogramScratch
	count, errs, hist := scratch.mergeBuckets(buckets[:], 1, 5)
	if count != 0 || errs != 0 || hist != nil {
		t.Fatal("expired series should not allocate a merged histogram")
	}
}

func TestClosedWindowDoesNotLoseOldestBucketOrIncludeNext(t *testing.T) {
	a := New(WithCompletedWindow(), WithWindowSeconds(2))
	for i := int64(0); i < 3; i++ {
		tx := protocol.Transaction{Protocol: protocol.ProtoHTTP1, Endpoint: "/smoke", IsError: i == 2}
		a.Record(tx, "test", "local", time.Unix(100+i, 0))
	}
	for i, wantErrors := range []uint64{0, 1} {
		s := a.Snapshot(time.Unix(int64(101+i), 0))
		if len(s.Edges) != 1 || len(s.Endpoints) != 1 || s.Edges[0].Count != 2 ||
			s.Endpoints[0].Count != 2 || s.Edges[0].Errors != wantErrors || s.Endpoints[0].Errors != wantErrors {
			t.Fatalf("unexpected window %d: %+v", i, s)
		}
	}
}

func TestOverflowCollapsesAcrossServicesAndProtocols(t *testing.T) {
	a := New(WithMaxEndpoints(1))
	// Fill the edge budget without allocating a histogram for each service.
	for i := 0; i < MaxEdgeKeys; i++ {
		a.edges[EdgeKey{SrcService: strconv.Itoa(i)}] = &edgeSeries{}
	}
	now := time.Unix(1000, 0)
	tx := protocol.Transaction{Protocol: protocol.ProtoRedis, Method: "GET"}
	first := a.Record(tx, "client", "cache", now)
	if first.Endpoint != "GET" {
		t.Fatal("missing endpoint should use method")
	}
	for i := 0; i < 24; i++ {
		tx.Protocol = protocol.Protocol(1 + i%3)
		key := a.Record(tx, "src"+strconv.Itoa(i), "dst"+strconv.Itoa(i), now)
		if key.Endpoint != OverflowEndpoint || key.Service != OverflowEndpoint || key.Protocol != OverflowEndpoint {
			t.Fatalf("not fully collapsed: %+v", key)
		}
	}
	if len(a.endpoints) != 2 || len(a.edges) != MaxEdgeKeys+1 || len(a.hotKeys) != 2 {
		t.Fatalf("unbounded maps: %d, %d, %d", len(a.endpoints), len(a.edges), len(a.hotKeys))
	}
	tx.Protocol = protocol.ProtoRedis
	if got := a.Record(tx, "client", "cache", now); got != first || a.CardinalityOverflows() != 24 {
		t.Fatalf("existing key no longer tracked separately: %+v", got)
	}
}

func TestAggregator_PercentilesWindowAndOverflow(t *testing.T) {
	a := New(WithWindowSeconds(5), WithMaxEndpoints(2))
	base := time.Unix(1000, 0)

	// Record 100 latencies: 1ms..100ms on /users/:id.
	for i := 1; i <= 100; i++ {
		a.Record(protocol.Transaction{
			Protocol:   protocol.ProtoHTTP1,
			Method:     "GET",
			Endpoint:   "/users/:id",
			StatusCode: 200,
			IsError:    i > 95,
			LatencyNs:  uint64(i) * 1_000_000,
		}, "nginx", "api-server", base)
	}

	// Second endpoint fits; third triggers __overflow__.
	a.Record(protocol.Transaction{
		Protocol:  protocol.ProtoRedis,
		Method:    "GET",
		Endpoint:  "GET user:*",
		LatencyNs: 500_000,
	}, "api-server", "redis", base)

	a.Record(protocol.Transaction{
		Protocol:  protocol.ProtoMySQL,
		Method:    "SELECT",
		Endpoint:  "SELECT * FROM orders WHERE id = ?",
		IsSlow:    true,
		LatencyNs: 80_000_000,
	}, "api-server", "mysql", base)

	snap := a.Snapshot(base)
	if snap.CardinalityOverflows != 1 {
		t.Fatalf("CardinalityOverflows = %d, want 1", snap.CardinalityOverflows)
	}
	if len(snap.SlowItems) != 1 {
		t.Fatalf("expected 1 slow item, got %d", len(snap.SlowItems))
	}
	if len(snap.HotKeys) != 1 || snap.HotKeys[0].Count != 1 {
		t.Fatalf("unexpected hot keys: %+v", snap.HotKeys)
	}

	var foundHTTP bool
	for _, ep := range snap.Endpoints {
		if ep.Endpoint == "/users/:id" {
			foundHTTP = true
			if ep.Count != 100 || ep.Errors != 5 || ep.QPS != 20 {
				t.Fatalf("unexpected HTTP counts: %+v", ep)
			}
			if ep.P50Ms < 49 || ep.P50Ms > 51 || ep.P99Ms < 98 || ep.P99Ms > 100 {
				t.Fatalf("unexpected percentiles: %+v", ep)
			}
		}
	}
	if !foundHTTP {
		t.Fatalf("missing /users/:id endpoint in snapshot")
	}

	// Advance past window expiry: metrics should expire cleanly.
	expired := a.Snapshot(base.Add(10 * time.Second))
	if len(expired.Endpoints) != 0 || len(expired.Edges) != 0 {
		t.Fatalf("expected expired snapshot to be empty, got %+v", expired)
	}
}

func TestAggregator_ConcurrentRaceFree(t *testing.T) {
	a := New(WithWindowSeconds(10))
	now := time.Unix(2000, 0)

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				a.Record(protocol.Transaction{
					Protocol:  protocol.ProtoHTTP1,
					Method:    "GET",
					Endpoint:  "/fast",
					LatencyNs: uint64((i%20)+1) * 100_000,
				}, "client", "api", now)
				if i%25 == 0 {
					_ = a.Snapshot(now)
				}
			}
		}()
	}
	wg.Wait()

	snap := a.Snapshot(now)
	if len(snap.Endpoints) != 1 || snap.Endpoints[0].Count != 800 {
		t.Fatalf("expected 800 total recorded requests, got %+v", snap.Endpoints)
	}
}

func TestAggregator_HotKeysExpireAndCompletedWindow(t *testing.T) {
	a := New(WithWindowSeconds(3), WithCompletedWindow())
	base := time.Unix(3000, 0)

	// Record Redis requests across 3 consecutive seconds [3000, 3002].
	for i := 0; i < 3; i++ {
		a.Record(protocol.Transaction{
			Protocol:  protocol.ProtoRedis,
			Method:    "GET",
			Endpoint:  "GET user:*",
			LatencyNs: 300_000,
		}, "api-server", "redis", base.Add(time.Duration(i)*time.Second))
	}

	// Next window's first second starts at 3003; extra slot keeps 3000 intact for completed-window read.
	a.Record(protocol.Transaction{
		Protocol:  protocol.ProtoRedis,
		Method:    "GET",
		Endpoint:  "GET user:*",
		LatencyNs: 300_000,
	}, "api-server", "redis", base.Add(3*time.Second))

	completed := a.Snapshot(base.Add(3*time.Second - time.Nanosecond))
	if len(completed.HotKeys) != 1 || completed.HotKeys[0].Count != 3 {
		t.Fatalf("expected completed window hotkey count=3, got %+v", completed.HotKeys)
	}

	// Advance far enough to expire all 4 slots (windowSec + 1).
	a.Expire(base.Add(10 * time.Second))
	afterExpire := a.Snapshot(base.Add(10 * time.Second))
	if len(afterExpire.HotKeys) != 0 {
		t.Fatalf("expected hotkeys cleared after expire, got %+v", afterExpire.HotKeys)
	}
	for _, buckets := range a.hotKeys {
		for _, b := range buckets {
			if b.count != 0 {
				t.Fatalf("expected raw expired hotkey bucket reset to 0, got %+v", b)
			}
		}
	}
}

func TestAggregator_ExpireEvictsIdleEdges(t *testing.T) {
	a := New(WithWindowSeconds(5))
	base := time.Unix(4000, 0)

	// Record many distinct edges (simulating churned peers).
	for i := 0; i < 800; i++ {
		a.Record(protocol.Transaction{
			Protocol: protocol.ProtoHTTP1, Endpoint: "/ok", LatencyNs: 100_000,
		}, "10.0.0."+strconv.Itoa(i), "api", base)
	}
	if len(a.edges) != 800 {
		t.Fatalf("expected 800 edges, got %d", len(a.edges))
	}

	// Once past window and near capacity (800 >= 1024*3/4), Expire evicts idle edges.
	a.Expire(base.Add(10 * time.Second))
	if len(a.edges) != 0 {
		t.Fatalf("expected idle edges evicted near cap, got %d", len(a.edges))
	}

	// A single edge is evicted after edgeIdleTTL even below capacity threshold.
	a.Record(protocol.Transaction{
		Protocol: protocol.ProtoHTTP1, Endpoint: "/ok", LatencyNs: 100_000,
	}, "10.0.0.1", "api", base)
	a.Expire(base.Add(time.Duration(edgeIdleTTL+5) * time.Second))
	if len(a.edges) != 0 {
		t.Fatalf("expected idle edge evicted after TTL, got %d", len(a.edges))
	}
}
