package aggregator

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

// Keep all labels active at one observation per second, without a probe, UI,
// exporter, or wall-clock scheduler. Run without -race and use -benchtime=1x.
func BenchmarkManyQuietRoutes(b *testing.B) {
	for _, tc := range []struct{ routes, secs int }{{512, 4}, {2048, 1}} {
		b.Run(fmt.Sprintf("%dx%ds", tc.routes, tc.secs), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				paths := make([]string, tc.routes)
				for j := range paths {
					paths[j] = fmt.Sprintf("/r-%d", j)
				}
				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				b.StartTimer()
				a := New(WithWindowSeconds(tc.secs))
				for sec := 0; sec < tc.secs; sec++ {
					for j, path := range paths {
						a.Record(protocol.Transaction{Protocol: protocol.ProtoHTTP1, Endpoint: path, StatusCode: 200, LatencyNs: uint64(1000+j) * 1000}, "client", "service", time.Unix(1000+int64(sec), 0))
					}
				}
				b.StopTimer()
				runtime.GC()
				runtime.ReadMemStats(&after)
				b.ReportMetric(float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/1024, "retained-KiB")
				s := a.Snapshot(time.Unix(999+int64(tc.secs), 0))
				if len(s.Endpoints) != tc.routes || len(s.Edges) != 1 || s.Edges[0].Count != uint64(tc.routes*tc.secs) {
					b.Fatal("routes or count mismatch")
				}
				for _, e := range s.Endpoints {
					if e.Count != uint64(tc.secs) {
						b.Fatal("per-route count mismatch")
					}
				}
				runtime.KeepAlive(paths)
				runtime.KeepAlive(a)
			}
		})
	}
}
