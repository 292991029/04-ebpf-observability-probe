// Package diagnosis analyzes exported aggregate windows without a running
// probe. Its wire format deliberately has no dependency on Linux or bpf2go.
package diagnosis

import (
	"fmt"
	"strings"
	"time"
)

// Frame can wrap the probe's aggregator.Snapshot or this package's projection.
// The counters are cumulative, including Snapshot.CardinalityOverflows.
type Frame[T any] struct {
	Snapshot        T      `json:"snapshot"`
	RingbufDrops    uint64 `json:"ringbuf_drops"`
	MapFullDrops    uint64 `json:"map_full_drops"`
	StreamOverflows uint64 `json:"stream_overflows"`
	Synthetic       bool   `json:"synthetic,omitempty"`
}

type Window Frame[Snapshot]

// Snapshot ignores live transactions and recorded payloads. Rates are derived
// from counts so a stale display field cannot change an alarm.
type Snapshot struct {
	WindowSec            int
	CapturedAt           time.Time
	Endpoints            []Endpoint
	Edges                []Edge
	CardinalityOverflows uint64
}

type Route struct {
	Service, Protocol, Endpoint string
}

func (r Route) String() string {
	return r.Service + " · " + r.Protocol + " · " + r.Endpoint
}

type Sample struct {
	Count, Errors uint64
	P99Ms         float64
}

type Endpoint struct {
	Route
	Sample
}

type Link struct {
	SrcService, DstService, Protocol string
}

type Edge struct {
	Link
	Sample
}

func (s Sample) valid() bool {
	return s.Errors <= s.Count && (s.Count == 0 || s.P99Ms > 0)
}

func (w Window) validate(prev *Window) error {
	s := w.Snapshot
	if s.CapturedAt.IsZero() || s.WindowSec < 1 || s.WindowSec > 300 {
		return fmt.Errorf("缺少 CapturedAt 或 WindowSec 超出 1–300 秒范围")
	}
	if prev != nil {
		if prev.Synthetic != w.Synthetic || prev.Snapshot.WindowSec != s.WindowSec {
			return fmt.Errorf("不可混合不同窗口长度或不同来源的快照")
		}
		if !s.CapturedAt.After(prev.Snapshot.CapturedAt) {
			return fmt.Errorf("CapturedAt 必须严格递增")
		}
	}
	seen := make(map[Route]bool, len(s.Endpoints))
	for _, e := range s.Endpoints {
		if e.Service == "" || e.Protocol == "" || e.Endpoint == "" || !e.valid() || seen[e.Route] {
			return fmt.Errorf("端点字段缺失、数值不合法或重复出现 %q", e.Route)
		}
		seen[e.Route] = true
	}
	edges := make(map[Link]bool, len(s.Edges))
	for _, e := range s.Edges {
		if e.SrcService == "" || e.DstService == "" || e.Protocol == "" || !e.valid() || edges[e.Link] {
			return fmt.Errorf("拓扑边字段缺失、数值不合法或重复出现 %v", e.Link)
		}
		edges[e.Link] = true
	}
	return nil
}

func quality(w Window, prev *Window) string {
	var notes []string
	if prev == nil {
		if w.RingbufDrops|w.MapFullDrops|w.StreamOverflows|w.Snapshot.CardinalityOverflows != 0 {
			return "首窗累计计数非零，无法确定增量"
		}
		return ""
	}
	// Aggregator buckets are keyed by Unix seconds, not wall-clock durations.
	step := w.Snapshot.CapturedAt.Unix() - prev.Snapshot.CapturedAt.Unix()
	if step != int64(w.Snapshot.WindowSec) {
		notes = append(notes, fmt.Sprintf("采样间隔 %d 秒，可能重叠或缺窗", step))
	}
	delta := func(name string, current, last uint64) {
		switch {
		case current < last:
			notes = append(notes, name+"计数重置")
		case current > last:
			notes = append(notes, fmt.Sprintf("%s +%d", name, current-last))
		}
	}
	delta("环形缓冲区丢失", w.RingbufDrops, prev.RingbufDrops)
	delta("映射表丢失", w.MapFullDrops, prev.MapFullDrops)
	delta("流重组溢出", w.StreamOverflows, prev.StreamOverflows)
	delta("标签折叠", w.Snapshot.CardinalityOverflows, prev.Snapshot.CardinalityOverflows)
	return strings.Join(notes, "，")
}
