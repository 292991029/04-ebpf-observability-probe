package main

import (
	"fmt"
	"runtime"
	"strconv"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
	"github.com/292991029/04-ebpf-observability-probe/internal/protocol"
)

// The three active phases use the same label set. The burst adds one dense
// route, while most series stay sparse. All transactions share a single edge.
type phase struct {
	name          string
	copies, extra int
	latency       time.Duration
}

var phases = [...]phase{
	{"高峰", 2, 256, 24 * time.Millisecond},
	{"稳定", 1, 0, 6 * time.Millisecond},
	{"空闲", 0, 0, 0},
	{"恢复", 1, 0, 6 * time.Millisecond},
}

type stage struct {
	Round                            int
	Name                             string
	VirtualSeconds                   int
	Requests, Observed, EdgeObserved uint64
	Folded, Gap                      uint64
	LastSeries                       int
	SampledPeakBytes, AfterGCBytes   uint64
	WorkNS                           int64
	RequestsPerSec                   float64
}

type scenario struct {
	Endpoints, WindowSec, VirtualSeconds int
	BeforeGCBytes, SampledPeakBytes      uint64
	Requests, Observed, Folded, Gap      uint64
	WorkNS                               int64
	RequestsPerSec                       float64
	RecoveredRounds                      int
	Stages                               []stage
}

type matrix struct {
	GoVersion, OS, Arch                   string
	Procs, Limit, WindowsPerPhase, Rounds int
	ElapsedNS                             int64
	Cases                                 []scenario
}

func heap() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func rate(n uint64, ns int64) float64 {
	if ns <= 0 {
		return 0
	}
	return float64(n) / time.Duration(ns).Seconds()
}

func gap(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

// Check *each* disjoint window. Reconcile both projections independently;
// counting the same requests in the endpoint and edge views would double them.
func check(s aggregator.Snapshot, p phase, labels map[string]int, limit, seconds int, before uint64, st *stage) error {
	n := len(labels)
	want := uint64((n*p.copies + p.extra) * seconds)
	wantFolded := uint64(max(0, n-limit) * p.copies * seconds)
	wantSeries := min(n, limit)
	if wantFolded != 0 {
		wantSeries++
	}
	if p.copies == 0 {
		wantSeries = 0
	}
	var observed, edges, folded uint64
	valid := s.WindowSec == seconds && len(s.Endpoints) == wantSeries
	seen := make(map[string]bool, len(s.Endpoints))
	for _, ep := range s.Endpoints {
		observed += ep.Count
		if seen[ep.Endpoint] {
			valid = false
		}
		seen[ep.Endpoint] = true
		if ep.Endpoint == aggregator.OverflowEndpoint {
			folded += ep.Count
			continue
		}
		index, ok := labels[ep.Endpoint]
		perSecond := p.copies
		if index == 0 {
			perSecond += p.extra
		}
		if !ok || index >= limit || ep.Count != uint64(perSecond*seconds) {
			valid = false
		}
	}
	for _, e := range s.Edges {
		edges += e.Count
	}
	st.LastSeries = len(s.Endpoints)
	st.Observed += observed
	st.Folded += folded
	st.EdgeObserved += edges
	st.Gap += gap(want, observed)
	if !valid || want != observed || edges != want || folded != wantFolded || s.CardinalityOverflows != before+wantFolded ||
		(want == 0 && len(s.Edges) != 0) || (want != 0 && len(s.Edges) != 1) {
		return fmt.Errorf("请求 %d，端点 %d，边 %d，折叠 %d/%d，明细及汇总组 %d/%d，累计折叠 %d/%d",
			want, observed, edges, folded, wantFolded, len(s.Endpoints), wantSeries, s.CardinalityOverflows, before+wantFolded)
	}
	return nil
}

func runCase(n, seconds, limit, windows, rounds int) (scenario, error) {
	r := scenario{Endpoints: n, WindowSec: seconds, Stages: make([]stage, 0, len(phases)*rounds)}
	tx := make([]protocol.Transaction, n)
	labels := make(map[string]int, n)
	for i := range tx {
		path := "/series/" + strconv.Itoa(i)
		tx[i] = protocol.Transaction{Protocol: protocol.ProtoHTTP1, Method: "GET", Endpoint: path, StatusCode: 200}
		labels[path] = i
	}
	runtime.GC()
	r.BeforeGCBytes = heap()
	a := aggregator.New(aggregator.WithWindowSeconds(seconds), aggregator.WithMaxEndpoints(limit))
	epoch := time.Unix(1700000000, 0)
	var steady stage
	for round := 1; round <= rounds; round++ {
		for phaseIndex, p := range phases {
			st := stage{Round: round, Name: p.name, VirtualSeconds: seconds * windows}
			for i := range tx {
				tx[i].LatencyNs = uint64(p.latency)
			}
			for window := 0; window < windows; window++ {
				var at time.Time
				for sec := 0; sec < seconds; sec++ {
					at = epoch.Add(time.Duration(r.VirtualSeconds) * time.Second)
					start := time.Now()
					for pass := 0; pass < p.copies; pass++ {
						for i := range tx {
							a.Record(tx[i], "client", "api", at)
						}
					}
					for i := 0; i < p.extra; i++ {
						a.Record(tx[0], "client", "api", at)
					}
					a.Expire(at)
					st.WorkNS += time.Since(start).Nanoseconds()
					st.Requests += uint64(n*p.copies + p.extra)
					st.SampledPeakBytes = max(st.SampledPeakBytes, heap())
					r.VirtualSeconds++
				}
				start := time.Now()
				snap := a.Snapshot(at)
				st.WorkNS += time.Since(start).Nanoseconds()
				st.SampledPeakBytes = max(st.SampledPeakBytes, heap())
				if err := check(snap, p, labels, limit, seconds, r.Folded+st.Folded, &st); err != nil {
					return r, fmt.Errorf("端点 %d，窗口 %ds，第 %d 轮%s，第 %d 窗，%w", n, seconds, round, p.name, window+1, err)
				}
			}
			runtime.GC()
			st.AfterGCBytes = heap()
			// Keep the actual aggregator rooted during the final measurement.
			runtime.KeepAlive(a)
			runtime.KeepAlive(tx)
			runtime.KeepAlive(labels)
			st.RequestsPerSec = rate(st.Requests, st.WorkNS)
			r.Stages = append(r.Stages, st)
			r.SampledPeakBytes = max(r.SampledPeakBytes, st.SampledPeakBytes)
			r.Requests += st.Requests
			r.Observed += st.Observed
			r.Gap += st.Gap
			r.Folded += st.Folded
			r.WorkNS += st.WorkNS
			switch phaseIndex {
			case 1:
				steady = st
			case 3:
				if st.Observed != steady.Observed || st.LastSeries != steady.LastSeries || st.Folded != steady.Folded {
					return r, fmt.Errorf("第 %d 轮恢复未达到稳定阶段的请求数、端点数或折叠数", round)
				}
				r.RecoveredRounds++
			}
		}
	}
	r.RequestsPerSec = rate(r.Requests, r.WorkNS)
	return r, nil
}

func runMatrix(limit, windows, rounds int) (matrix, error) {
	start := time.Now()
	m := matrix{GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH, Procs: runtime.GOMAXPROCS(0), Limit: limit, WindowsPerPhase: windows, Rounds: rounds}
	for _, n := range []int{32, 2048, 4096} {
		for _, seconds := range []int{1, 10, 60} {
			c, err := runCase(n, seconds, limit, windows, rounds)
			if err != nil {
				return matrix{}, err
			}
			m.Cases = append(m.Cases, c)
		}
	}
	m.ElapsedNS = time.Since(start).Nanoseconds()
	return m, nil
}
