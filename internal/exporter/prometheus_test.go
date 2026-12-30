package exporter

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

func TestExporter_ContractMetricsAndDeltas(t *testing.T) {
	exp := New()

	exp.RecordTransaction(protocol.Transaction{
		Protocol:   protocol.ProtoHTTP1,
		Method:     "GET",
		Endpoint:   "/users/:id",
		StatusCode: 500,
		IsError:    true,
		IsTLS:      true,
		LatencyNs:  12_000_000,
	}, aggregator.EndpointKey{Service: "nginx", Protocol: "HTTPS", Endpoint: "/users/:id"})

	exp.RecordTransaction(protocol.Transaction{
		Protocol:  protocol.ProtoMySQL,
		Method:    "SELECT",
		Endpoint:  "SELECT * FROM orders WHERE id = ?",
		IsSlow:    true,
		LatencyNs: 80_000_000,
	}, aggregator.EndpointKey{Service: "mysql", Protocol: "MYSQL", Endpoint: "SELECT * FROM orders WHERE id = ?"})

	exp.SyncKernelStats(ebpf.Stats{EventsEmitted: 100, RingbufDrops: 2, MapFullDrops: 1, TruncatedEvents: 4, TLSSuppressed: 5}, 12, 1)
	exp.SyncKernelStats(ebpf.Stats{EventsEmitted: 150, RingbufDrops: 2, MapFullDrops: 3, TruncatedEvents: 7, TLSSuppressed: 9}, 10, 3)
	exp.SetActiveIncidents(2)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	exp.Handler().ServeHTTP(rec, req)

	body := rec.Body.String()
	wantContains := []string{
		`ebpf_probe_requests_total{endpoint="/users/:id",protocol="HTTPS",service="nginx",status_class="5xx"} 1`,
		`ebpf_probe_request_duration_seconds_count{endpoint="/users/:id",protocol="HTTPS",service="nginx"} 1`,
		`ebpf_probe_slow_queries_total{protocol="MYSQL",service="mysql"} 1`,
		`ebpf_probe_active_connections{protocol="tcp",tls="any"} 10`,
		`ebpf_probe_ringbuf_dropped_total 2`,
		`ebpf_probe_map_full_drops_total 3`,
		`ebpf_probe_truncated_events_total 7`,
		`ebpf_probe_events_emitted_total{type="all"} 150`,
		`ebpf_probe_cardinality_overflow_total 3`,
		`ebpf_probe_active_incidents 2`,
	}
	for _, want := range wantContains {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric line %q in:\n%s", want, body)
		}
	}
}

func TestExporter_DebugStatusEndpoint(t *testing.T) {
	exp := New()
	exp.SetStatusProvider(func() any {
		return map[string]any{"mode": "l7", "seeded_conns": 5}
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/debug/status", nil)
	exp.routes(req.Context()).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"seeded_conns":5`) {
		t.Fatalf("unexpected /debug/status response: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestEndpointLimitAlsoBoundsExportedSeries(t *testing.T) {
	exp := New()
	agg := aggregator.New(aggregator.WithMaxEndpoints(2))
	now := time.Unix(1000, 0)
	for i := 0; i < 50; i++ {
		tx := protocol.Transaction{
			Protocol: protocol.ProtoHTTP1, Endpoint: fmt.Sprintf("/item/%d", i),
			IsTLS: i%2 == 0, IsSlow: true, StatusCode: 200,
		}
		key := agg.Record(tx, "client", fmt.Sprintf("dst-%d", i), now)
		exp.RecordTransaction(tx, key)
	}
	if got := agg.CardinalityOverflows(); got != 48 {
		t.Fatalf("collapsed %d transactions, want 48", got)
	}
	families, err := exp.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, family := range families {
		switch family.GetName() {
		case "ebpf_probe_requests_total", "ebpf_probe_request_duration_seconds", "ebpf_probe_slow_queries_total":
			if n := len(family.Metric); n != 3 {
				t.Errorf("%s: got %d label sets, want 2 detailed and 1 overflow", family.GetName(), n)
			}
			checked++
		}
	}
	if checked != 3 {
		t.Fatalf("missing metric families, found %d", checked)
	}
}

func TestHealthFollowsReaderContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mux := New().routes(ctx)
	for _, want := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if rec.Code != want {
			t.Fatalf("got %d, want %d", rec.Code, want)
		}
		cancel()
	}
}
