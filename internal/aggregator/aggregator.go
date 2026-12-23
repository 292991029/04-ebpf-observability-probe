package aggregator

import (
	"sync"
	"time"

	"github.com/HdrHistogram/hdrhistogram-go"

	"github.com/mini-pixie/ebpf-observability-probe/internal/protocol"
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
	hist     *hdrhistogram.Histogram
}

type endpointSeries struct {
	buckets []bucket
}

type edgeSeries struct {
	isTLS   bool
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

// Aggregator tracks rolling-window HDR histograms, service topology edges,
// slow queries, Redis hot keys, and recent live transactions.
type Aggregator struct {
	mu                   sync.RWMutex
	windowSec            int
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

func (a *Aggregator) Record(tx protocol.Transaction, srcService, dstService string, now time.Time) {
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
		ek.Endpoint = OverflowEndpoint
	}
	es := a.ensureEndpointSeries(ek)
	a.recordBucket(es.buckets, sec, latUs, tx.IsError)

	edgeKey := EdgeKey{SrcService: srcService, DstService: dstService, Protocol: proto}
	if _, exists := a.edges[edgeKey]; !exists && len(a.edges) >= MaxEdgeKeys {
		edgeKey.DstService = OverflowEndpoint
	}
	edge := a.ensureEdgeSeries(edgeKey)
	if tx.IsTLS {
		edge.isTLS = true
	}
	a.recordBucket(edge.buckets, sec, latUs, tx.IsError)

	if tx.Protocol == protocol.ProtoRedis {
		hk := a.ensureHotKeyBuckets(ek)
		idx := int(sec % int64(a.windowSec))
		if idx < 0 {
			idx += a.windowSec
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

	endpoints := make([]EndpointStat, 0, len(a.endpoints))
	for k, series := range a.endpoints {
		count, errs, merged := mergeBuckets(series.buckets, cutoff)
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
		count, errs, merged := mergeBuckets(series.buckets, cutoff)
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
			if b.sec >= cutoff {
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

func (a *Aggregator) ensureEndpointSeries(k EndpointKey) *endpointSeries {
	if s, ok := a.endpoints[k]; ok {
		return s
	}
	s := &endpointSeries{buckets: make([]bucket, a.windowSec)}
	a.endpoints[k] = s
	return s
}

func (a *Aggregator) ensureEdgeSeries(k EdgeKey) *edgeSeries {
	if s, ok := a.edges[k]; ok {
		return s
	}
	s := &edgeSeries{buckets: make([]bucket, a.windowSec)}
	a.edges[k] = s
	return s
}

func (a *Aggregator) ensureHotKeyBuckets(k EndpointKey) []counterBucket {
	if b, ok := a.hotKeys[k]; ok {
		return b
	}
	b := make([]counterBucket, a.windowSec)
	a.hotKeys[k] = b
	return b
}

func (a *Aggregator) recordBucket(buckets []bucket, sec int64, latUs int64, isErr bool) {
	idx := int(sec % int64(a.windowSec))
	if idx < 0 {
		idx += a.windowSec
	}
	b := &buckets[idx]
	if b.hist == nil {
		b.hist = hdrhistogram.New(MinLatencyUs, MaxLatencyUs, SigFigs)
		b.sec = sec
	} else if b.sec != sec {
		b.hist.Reset()
		b.sec = sec
		b.count = 0
		b.errCount = 0
	}
	b.count++
	if isErr {
		b.errCount++
	}
	_ = b.hist.RecordValue(latUs)
}

func mergeBuckets(buckets []bucket, cutoff int64) (uint64, uint64, *hdrhistogram.Histogram) {
	var total, errs uint64
	merged := hdrhistogram.New(MinLatencyUs, MaxLatencyUs, SigFigs)
	for i := range buckets {
		b := &buckets[i]
		if b.sec >= cutoff && b.count > 0 && b.hist != nil {
			total += b.count
			errs += b.errCount
			merged.Merge(b.hist)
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
