package exporter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mini-pixie/ebpf-observability-probe/internal/ebpf"
	"github.com/mini-pixie/ebpf-observability-probe/internal/protocol"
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
	}, "nginx")

	exp.RecordTransaction(protocol.Transaction{
		Protocol:  protocol.ProtoMySQL,
		Method:    "SELECT",
		Endpoint:  "SELECT * FROM orders WHERE id = ?",
		IsSlow:    true,
		LatencyNs: 80_000_000,
	}, "mysql")

	exp.SyncKernelStats(ebpf.Stats{EventsEmitted: 100, RingbufDrops: 2, TLSSuppressed: 5}, 12, 1)
	exp.SyncKernelStats(ebpf.Stats{EventsEmitted: 150, RingbufDrops: 2, TLSSuppressed: 9}, 10, 3)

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
		`ebpf_probe_events_emitted_total{type="all"} 150`,
		`ebpf_probe_cardinality_overflow_total 3`,
	}
	for _, want := range wantContains {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric line %q in:\n%s", want, body)
		}
	}
}
