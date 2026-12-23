package aggregator

import (
	"sync"
	"testing"
	"time"

	"github.com/mini-pixie/ebpf-observability-probe/internal/protocol"
)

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
