package diagnosis

import (
	"encoding/json"
	"io"
	"time"
)

// Demo creates synthetic aggregate windows only. No network or kernel access.
func Demo(out io.Writer, normal bool) error {
	enc := json.NewEncoder(out)
	start := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	var drops uint64
	for i := 0; i < 20; i++ {
		request := Sample{1000, 2, float64(11 + i%3)}
		db := Sample{800, 1, float64(4 + i%3)}
		if !normal {
			switch i {
			case 8:
				drops += 23
				request.P99Ms = 45
			case 10, 11, 12, 13:
				request.P99Ms = []float64{49, 65, 79, 56}[i-10]
				request.Errors = 70
				db.P99Ms = []float64{37, 51, 63, 44}[i-10]
			case 17:
				request = Sample{12, 1, 33}
			}
		}
		w := Window{Synthetic: true, RingbufDrops: drops, Snapshot: Snapshot{
			WindowSec: 10, CapturedAt: start.Add(time.Duration(i+1) * 10 * time.Second),
			Endpoints: []Endpoint{
				{Route{"checkout", "HTTP", "/orders/:id"}, request},
				{Route{"catalog", "HTTP", "/products"}, Sample{600, 1, 8}},
			},
			Edges: []Edge{
				{Link{"checkout", "orders-db", "MYSQL"}, db},
				{Link{"checkout", "cache", "REDIS"}, Sample{900, 0, 2}},
			},
		}}
		if err := enc.Encode(w); err != nil {
			return err
		}
	}
	return nil
}
