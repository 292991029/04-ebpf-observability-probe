package aggregator

import (
	"sync"
	"time"

	"github.com/HdrHistogram/hdrhistogram-go"

	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

const (
	MinLatencyUs     = int64(1)
	MaxLatencyUs     = int64(60_000_000) // 60s
	SigFigs          = 3
	DefaultWindowSec = 10
	MaxEndpointKeys  = 2048
	MaxEdgeKeys      = 1024
	MaxRecentTxns    = 100
	MaxSlowItems     = 100
	OverflowEndpoint = "__overflow__"
	// Avoid a full HDR array per second for infrequently accessed routes.
	sparseLimit = 128
	edgeIdleTTL = int64(300) // evict idle topology edges after 5 min
)

type EndpointKey struct {
	Service  string
	Protocol string
	Endpoint string
}

type EdgeKey struct {
	SrcService string
	DstService string
	Protocol   string
}

type EndpointStat struct {
	Service    string
	Protocol   string
	Endpoint   string
	Count      uint64
	Errors     uint64
	QPS        float64
	ErrRatePct float64
	P50Ms      float64
	P95Ms      float64
	P99Ms      float64
}

type EdgeStat struct {
	SrcService string
	DstService string
	Protocol   string
	IsTLS      bool
	Count      uint64
	Errors     uint64
	QPS        float64
	ErrRatePct float64
	P50Ms      float64
	P95Ms      float64
	P99Ms      float64
}

type LiveTxn struct {
	Time       time.Time
	Protocol   string
	IsTLS      bool
	Service    string
	Method     string
	Endpoint   string
	StatusCode int
	IsError    bool
	IsSlow     bool
	LatencyMs  float64
}

type HotKeyStat struct {
	Service  string
	Endpoint string
	Count    uint64
	QPS      float64
}

type Snapshot struct {
	WindowSec            int
	CapturedAt           time.Time
	Endpoints            []EndpointStat
	Edges                []EdgeStat
	RecentTxns           []LiveTxn
	SlowItems            []LiveTxn
	HotKeys              []HotKeyStat
	CardinalityOverflows uint64
}

type bucket struct {
	sec      int64
	count    uint64
	errCount uint64
	samples  []uint32
	hist     *hdrhistogram.Histogram
}

type endpointSeries struct {
	buckets []bucket
}

type edgeSeries struct {
	isTLS   bool
	lastSec int64
	buckets []bucket
}

type counterBucket struct {
	sec   int64
	count uint64
}

type Option func(*Aggregator)

func WithWindowSeconds(sec int) Option {
	return func(a *Aggregator) {
		if sec > 0 && sec <= 300 {
			a.windowSec = sec
		}
	}
}

func WithMaxEndpoints(max int) Option {
	return func(a *Aggregator) {
		if max > 0 {
			a.maxEndpoints = max
		}
	}
}

// WithCompletedWindow keeps the oldest second until the next window's first
// second has finished. A writer can then export [end-window, end) while new
// requests are already being recorded. The normal TUI needs no extra slot.
func WithCompletedWindow() Option {
	return func(a *Aggregator) { a.keepPreviousSecond = true }
}

// Aggregator tracks rolling-window HDR histograms, service topology edges,
// slow queries, Redis hot keys, and recent live transactions.
type Aggregator struct {
	mu                   sync.RWMutex
	windowSec            int
	keepPreviousSecond   bool
	maxEndpoints         int
	endpoints            map[EndpointKey]*endpointSeries
	edges                map[EdgeKey]*edgeSeries
	hotKeys              map[EndpointKey][]counterBucket
	recent               []LiveTxn
	slow                 []LiveTxn
	cardinalityOverflows uint64
}

func New(opts ...Option) *Aggregator {
	a := &Aggregator{
		windowSec:    DefaultWindowSec,
		maxEndpoints: MaxEndpointKeys,
		endpoints:    make(map[EndpointKey]*endpointSeries),
		edges:        make(map[EdgeKey]*edgeSeries),
		hotKeys:      make(map[EndpointKey][]counterBucket),
		recent:       make([]LiveTxn, 0, MaxRecentTxns),
		slow:         make([]LiveTxn, 0, MaxSlowItems),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

func clampLatencyUs(latencyNs uint64) int64 {
	us := int64(latencyNs / 1000)
	if us < MinLatencyUs {
		return MinLatencyUs
	}
	if us > MaxLatencyUs {
		return MaxLatencyUs
	}
	return us
}

func protocolLabel(tx protocol.Transaction) string {
	if tx.Protocol == protocol.ProtoHTTP1 && tx.IsTLS {
		return "HTTPS"
	}
	return tx.Protocol.String()
}

// Record returns the bounded label set for this transaction. Exporters must
// reuse this key so that the in-memory and Prometheus series stay in sync.
func (a *Aggregator) Record(tx protocol.Transaction, srcService, dstService string, now time.Time) EndpointKey {
	sec := now.Unix()
	latUs := clampLatencyUs(tx.LatencyNs)
	proto := protocolLabel(tx)

	if srcService == "" {
		srcService = "unknown"
	}
	if dstService == "" {
		dstService = srcService
	}

	endpoint := tx.Endpoint
	if endpoint == "" {
		endpoint = tx.Method
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	ek := EndpointKey{Service: dstService, Protocol: proto, Endpoint: endpoint}
	if _, exists := a.endpoints[ek]; !exists && len(a.endpoints) >= a.maxEndpoints {
		a.cardinalityOverflows++
		// One shared bucket beyond the detailed series limit. Keeping the
		// service or protocol would allow every new service to allocate one.
		ek = EndpointKey{Service: OverflowEndpoint, Protocol: OverflowEndpoint, Endpoint: OverflowEndpoint}
	}
	es := a.ensureEndpointSeries(ek)
	a.recordBucket(es.buckets, sec, latUs, tx.IsError)

	edgeKey := EdgeKey{SrcService: srcService, DstService: dstService, Protocol: proto}
	if _, exists := a.edges[edgeKey]; !exists && len(a.edges) >= MaxEdgeKeys {
		edgeKey = EdgeKey{SrcService: OverflowEndpoint, DstService: OverflowEndpoint, Protocol: OverflowEndpoint}
	}
	edge := a.ensureEdgeSeries(edgeKey)
	edge.lastSec = sec
	if tx.IsTLS {
		edge.isTLS = true
	}
	a.recordBucket(edge.buckets, sec, latUs, tx.IsError)

	if tx.Protocol == protocol.ProtoRedis {
		hk := a.ensureHotKeyBuckets(ek)
		idx := int(sec % int64(len(hk)))
		if idx < 0 {
			idx += len(hk)
		}
		if hk[idx].sec != sec {
			hk[idx].sec = sec
			hk[idx].count = 0
		}
		hk[idx].count++
	}

	live := LiveTxn{
		Time:       now,
		Protocol:   proto,
		IsTLS:      tx.IsTLS,
		Service:    dstService,
		Method:     tx.Method,
		Endpoint:   endpoint,
		StatusCode: tx.StatusCode,
		IsError:    tx.IsError,
		IsSlow:     tx.IsSlow,
		LatencyMs:  float64(tx.LatencyNs) / 1e6,
	}
	appendRing(&a.recent, live, MaxRecentTxns)
	if tx.IsSlow || (tx.Protocol == protocol.ProtoMySQL && tx.IsError) {
		appendRing(&a.slow, live, MaxSlowItems)
	}
	return ek
}

func (a *Aggregator) CardinalityOverflows() uint64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cardinalityOverflows
}

func (a *Aggregator) Snapshot(now time.Time) Snapshot {
	cutoff := now.Unix() - int64(a.windowSec) + 1
	win := float64(a.windowSec)

	a.mu.RLock()
	defer a.mu.RUnlock()

	// The workspace belongs to this reader, and is reused across all series.
	var scratch histogramScratch
	endpoints := make([]EndpointStat, 0, len(a.endpoints))
	for k, series := range a.endpoints {
		count, errs, merged := scratch.mergeBuckets(series.buckets, cutoff, now.Unix())
		if count == 0 {
			continue
		}
		endpoints = append(endpoints, EndpointStat{
			Service:    k.Service,
			Protocol:   k.Protocol,
			Endpoint:   k.Endpoint,
			Count:      count,
			Errors:     errs,
			QPS:        float64(count) / win,
			ErrRatePct: float64(errs) * 100.0 / float64(count),
			P50Ms:      float64(merged.ValueAtQuantile(50.0)) / 1000.0,
			P95Ms:      float64(merged.ValueAtQuantile(95.0)) / 1000.0,
			P99Ms:      float64(merged.ValueAtQuantile(99.0)) / 1000.0,
		})
	}

	edges := make([]EdgeStat, 0, len(a.edges))
	for k, series := range a.edges {
		count, errs, merged := scratch.mergeBuckets(series.buckets, cutoff, now.Unix())
		if count == 0 {
			continue
		}
		edges = append(edges, EdgeStat{
			SrcService: k.SrcService,
			DstService: k.DstService,
			Protocol:   k.Protocol,
			IsTLS:      series.isTLS,
			Count:      count,
			Errors:     errs,
			QPS:        float64(count) / win,
			ErrRatePct: float64(errs) * 100.0 / float64(count),
			P50Ms:      float64(merged.ValueAtQuantile(50.0)) / 1000.0,
			P95Ms:      float64(merged.ValueAtQuantile(95.0)) / 1000.0,
			P99Ms:      float64(merged.ValueAtQuantile(99.0)) / 1000.0,
		})
	}

	hotKeys := make([]HotKeyStat, 0, len(a.hotKeys))
	for k, buckets := range a.hotKeys {
		var count uint64
		for _, b := range buckets {
			if b.sec >= cutoff && b.sec <= now.Unix() {
				count += b.count
			}
		}
		if count == 0 {
			continue
		}
		hotKeys = append(hotKeys, HotKeyStat{
			Service:  k.Service,
			Endpoint: k.Endpoint,
			Count:    count,
			QPS:      float64(count) / win,
		})
	}

	recentCopy := make([]LiveTxn, len(a.recent))
	copy(recentCopy, a.recent)
	slowCopy := make([]LiveTxn, len(a.slow))
	copy(slowCopy, a.slow)

	return Snapshot{
		WindowSec:            a.windowSec,
		CapturedAt:           now,
		Endpoints:            endpoints,
		Edges:                edges,
		RecentTxns:           recentCopy,
		SlowItems:            slowCopy,
		HotKeys:              hotKeys,
		CardinalityOverflows: a.cardinalityOverflows,
	}
}

func (a *Aggregator) slots() int {
	if a.keepPreviousSecond {
		return a.windowSec + 1
	}
	return a.windowSec
}

func (a *Aggregator) ensureEndpointSeries(k EndpointKey) *endpointSeries {
	if s, ok := a.endpoints[k]; ok {
		return s
	}
	s := &endpointSeries{buckets: make([]bucket, a.slots())}
	a.endpoints[k] = s
	return s
}

func (a *Aggregator) ensureEdgeSeries(k EdgeKey) *edgeSeries {
	if s, ok := a.edges[k]; ok {
		return s
	}
	s := &edgeSeries{buckets: make([]bucket, a.slots())}
	a.edges[k] = s
	return s
}

func (a *Aggregator) ensureHotKeyBuckets(k EndpointKey) []counterBucket {
	if b, ok := a.hotKeys[k]; ok {
		return b
	}
	b := make([]counterBucket, a.slots())
	a.hotKeys[k] = b
	return b
}

func (a *Aggregator) recordBucket(buckets []bucket, sec int64, latUs int64, isErr bool) {
	idx := int(sec % int64(len(buckets)))
	if idx < 0 {
		idx += len(buckets)
	}
	b := &buckets[idx]
	if b.sec != sec {
		// Do not keep a one-off burst's large histogram on a quiet route.
		*b = bucket{sec: sec, samples: b.samples[:0]}
	}
	b.count++
	if isErr {
		b.errCount++
	}
	if b.hist == nil {
		if len(b.samples) < sparseLimit {
			// Record() clamps to [1, 60,000,000] microseconds.
			b.samples = append(b.samples, uint32(latUs))
			return
		}
		b.hist = hdrhistogram.New(MinLatencyUs, MaxLatencyUs, SigFigs)
		for _, v := range b.samples {
			_ = b.hist.RecordValue(int64(v))
		}
		b.samples = nil
	}
	_ = b.hist.RecordValue(latUs)
}

// Expire releases samples even when a series stops receiving traffic. Endpoint
// labels stay reserved so the Prometheus series budget stays bounded over time;
// long-idle non-overflow topology edges (not exported to Prometheus) are evicted.
func (a *Aggregator) Expire(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	nowSec := now.Unix()
	oldest := nowSec - int64(a.slots()) + 1
	idleEvictSec := max(int64(a.slots())*2, edgeIdleTTL)
	clearExpired := func(buckets []bucket) bool {
		hasActive := false
		for i := range buckets {
			if buckets[i].count != 0 {
				if buckets[i].sec < oldest {
					buckets[i] = bucket{}
				} else {
					hasActive = true
				}
			}
		}
		return hasActive
	}
	for _, series := range a.endpoints {
		clearExpired(series.buckets)
	}
	nearEdgeCap := len(a.edges) >= MaxEdgeKeys*3/4
	for k, series := range a.edges {
		hasActive := clearExpired(series.buckets)
		if hasActive || k.SrcService == OverflowEndpoint || series.lastSec <= 0 {
			continue
		}
		if (nearEdgeCap && series.lastSec < oldest) || (nowSec-series.lastSec >= idleEvictSec) {
			delete(a.edges, k)
		}
	}
	for _, buckets := range a.hotKeys {
		for i := range buckets {
			if buckets[i].count != 0 && buckets[i].sec < oldest {
				buckets[i] = counterBucket{}
			}
		}
	}
}

type histogramScratch struct{ hist *hdrhistogram.Histogram }

func (s *histogramScratch) mergeBuckets(buckets []bucket, cutoff, through int64) (uint64, uint64, *hdrhistogram.Histogram) {
	var total, errs uint64
	// Most registered endpoints may be idle. Only allocate a scratch
	// histogram once a bucket in the requested window has data.
	var merged *hdrhistogram.Histogram
	for i := range buckets {
		b := &buckets[i]
		if b.sec >= cutoff && b.sec <= through && b.count > 0 {
			if merged == nil {
				if s.hist == nil {
					s.hist = hdrhistogram.New(MinLatencyUs, MaxLatencyUs, SigFigs)
				} else {
					s.hist.Reset()
				}
				merged = s.hist
			}
			total += b.count
			errs += b.errCount
			if b.hist != nil {
				merged.Merge(b.hist)
			} else {
				for _, v := range b.samples {
					_ = merged.RecordValue(int64(v))
				}
			}
		}
	}
	return total, errs, merged
}

func appendRing(slice *[]LiveTxn, item LiveTxn, capMax int) {
	if len(*slice) < capMax {
		*slice = append(*slice, item)
		return
	}
	copy(*slice, (*slice)[1:])
	(*slice)[capMax-1] = item
}
