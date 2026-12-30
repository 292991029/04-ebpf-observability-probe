package exporter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

var defaultDurationBuckets = []float64{
	0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
}

// Exporter exposes the contracted Prometheus metrics on an isolated Registry.
type Exporter struct {
	registry *prometheus.Registry

	requestsTotal       *prometheus.CounterVec
	requestDuration     *prometheus.HistogramVec
	slowQueriesTotal    *prometheus.CounterVec
	activeConns          *prometheus.GaugeVec
	ringbufDroppedTotal  prometheus.Counter
	mapFullDropsTotal    prometheus.Counter
	truncatedEventsTotal prometheus.Counter
	eventsEmittedTotal   *prometheus.CounterVec
	cardOverflowTotal    prometheus.Counter
	activeIncidents      prometheus.Gauge

	mu             sync.Mutex
	lastKernel     ebpf.Stats
	lastCardOverfl uint64
	statusFn       func() any
}

func New() *Exporter {
	reg := prometheus.NewRegistry()

	e := &Exporter{
		registry: reg,
		requestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ebpf_probe_requests_total",
			Help: "Total captured L7 requests.",
		}, []string{"service", "protocol", "endpoint", "status_class"}),
		requestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "ebpf_probe_request_duration_seconds",
			Help:    "Captured L7 request latency distribution in seconds.",
			Buckets: defaultDurationBuckets,
		}, []string{"service", "protocol", "endpoint"}),
		slowQueriesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ebpf_probe_slow_queries_total",
			Help: "Total captured slow requests / slow SQL queries.",
		}, []string{"service", "protocol"}),
		activeConns: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "ebpf_probe_active_connections",
			Help: "Current number of actively tracked connections.",
		}, []string{"protocol", "tls"}),
		ringbufDroppedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ebpf_probe_ringbuf_dropped_total",
			Help: "Total events dropped by kernel BPF RingBuffer.",
		}),
		mapFullDropsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ebpf_probe_map_full_drops_total",
			Help: "Total events dropped because a BPF map update failed or was full.",
		}),
		truncatedEventsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ebpf_probe_truncated_events_total",
			Help: "Total payload events truncated by max payload or iovec limits.",
		}),
		eventsEmittedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ebpf_probe_events_emitted_total",
			Help: "Total kernel eBPF events emitted.",
		}, []string{"type"}),
		cardOverflowTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ebpf_probe_cardinality_overflow_total",
			Help: "Total endpoints collapsed due to cardinality cap.",
		}),
		activeIncidents: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "ebpf_probe_active_incidents",
			Help: "Current number of active online anomaly incidents.",
		}),
	}

	reg.MustRegister(
		e.requestsTotal,
		e.requestDuration,
		e.slowQueriesTotal,
		e.activeConns,
		e.ringbufDroppedTotal,
		e.mapFullDropsTotal,
		e.truncatedEventsTotal,
		e.eventsEmittedTotal,
		e.cardOverflowTotal,
		e.activeIncidents,
	)
	return e
}

func statusClass(tx protocol.Transaction) string {
	if tx.Protocol == protocol.ProtoHTTP1 {
		switch {
		case tx.StatusCode >= 500:
			return "5xx"
		case tx.StatusCode >= 400:
			return "4xx"
		default:
			return "ok"
		}
	}
	if tx.IsError {
		return "err"
	}
	return "ok"
}

func (e *Exporter) RecordTransaction(tx protocol.Transaction, key aggregator.EndpointKey) {
	e.requestsTotal.WithLabelValues(key.Service, key.Protocol, key.Endpoint, statusClass(tx)).Inc()
	e.requestDuration.WithLabelValues(key.Service, key.Protocol, key.Endpoint).Observe(float64(tx.LatencyNs) / 1e9)
	if tx.IsSlow {
		e.slowQueriesTotal.WithLabelValues(key.Service, key.Protocol).Inc()
	}
}

// SyncKernelStats applies monotonic deltas from cumulative Per-CPU kernel counters.
func (e *Exporter) SyncKernelStats(st ebpf.Stats, activeConns int, cardinalityOverflows uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if st.RingbufDrops >= e.lastKernel.RingbufDrops {
		if d := st.RingbufDrops - e.lastKernel.RingbufDrops; d > 0 {
			e.ringbufDroppedTotal.Add(float64(d))
		}
	}
	if st.MapFullDrops >= e.lastKernel.MapFullDrops {
		if d := st.MapFullDrops - e.lastKernel.MapFullDrops; d > 0 {
			e.mapFullDropsTotal.Add(float64(d))
		}
	}
	if st.TruncatedEvents >= e.lastKernel.TruncatedEvents {
		if d := st.TruncatedEvents - e.lastKernel.TruncatedEvents; d > 0 {
			e.truncatedEventsTotal.Add(float64(d))
		}
	}
	if st.EventsEmitted >= e.lastKernel.EventsEmitted {
		if d := st.EventsEmitted - e.lastKernel.EventsEmitted; d > 0 {
			e.eventsEmittedTotal.WithLabelValues("all").Add(float64(d))
		}
	}
	if st.TLSSuppressed >= e.lastKernel.TLSSuppressed {
		if d := st.TLSSuppressed - e.lastKernel.TLSSuppressed; d > 0 {
			e.eventsEmittedTotal.WithLabelValues("tls_suppressed").Add(float64(d))
		}
	}
	if cardinalityOverflows >= e.lastCardOverfl {
		if d := cardinalityOverflows - e.lastCardOverfl; d > 0 {
			e.cardOverflowTotal.Add(float64(d))
		}
	}

	e.activeConns.WithLabelValues("tcp", "any").Set(float64(activeConns))
	e.lastKernel = st
	e.lastCardOverfl = cardinalityOverflows
}

// SetActiveIncidents updates the gauge reflecting online diagnosis state.
func (e *Exporter) SetActiveIncidents(n int) {
	if n < 0 {
		n = 0
	}
	e.activeIncidents.Set(float64(n))
}

func (e *Exporter) Handler() http.Handler {
	return promhttp.HandlerFor(e.registry, promhttp.HandlerOpts{})
}

// SetStatusProvider registers a callback served as JSON on /debug/status.
func (e *Exporter) SetStatusProvider(fn func() any) {
	e.mu.Lock()
	e.statusFn = fn
	e.mu.Unlock()
}

func (e *Exporter) routes(ctx context.Context) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", e.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if ctx.Err() != nil {
			http.Error(w, "stopping", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/debug/status", func(w http.ResponseWriter, _ *http.Request) {
		e.mu.Lock()
		fn := e.statusFn
		e.mu.Unlock()

		var payload any = map[string]string{"status": "ok"}
		if fn != nil {
			if v := fn(); v != nil {
				payload = v
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	})
	return mux
}

func (e *Exporter) ListenAndServe(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           e.routes(ctx),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutErr := srv.Shutdown(shutCtx)
		<-errCh
		return shutErr
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
