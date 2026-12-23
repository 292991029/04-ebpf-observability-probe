package diagnosis

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

const trendLimit = 120

type Point struct {
	At    time.Time
	Count uint64
	Values
	State, Reason string
}

type Event struct {
	At, Since       time.Time
	Route           Route
	State, Evidence string
	Related         []string
}

type QualityNote struct {
	At     time.Time
	Reason string
}

type Summary struct {
	Route                          Route
	Baseline                       *Baseline
	Trained, LowSamples, Incidents int
	Active                         bool
	Last                           Point
}

type Report struct {
	Start, End               time.Time
	WindowSec, Windows       int
	Synthetic                bool
	Ready, Incidents, Active int
	Endpoints                []Summary
	Events                   []Event
	Quality                  []QualityNote
	// Trend contains recent observations for Endpoints[0] only.
	Trend []Point
}

type track struct {
	reference
	summary    Summary
	previous   signal
	recovering bool
	since      time.Time
	trend      []Point
	next       int
}

func (t *track) remember(p Point) {
	t.summary.Last = p
	if len(t.trend) < trendLimit {
		t.trend = append(t.trend, p)
		return
	}
	t.trend[t.next] = p
	t.next = (t.next + 1) % trendLimit
}

func (t *track) step(p Point, related []string, report *Report) {
	if p.Reason != "" {
		t.previous, t.recovering = 0, false
		p.State = "可信度低"
	} else if t.Base == nil {
		t.learn(p.Values)
		p.State = "学习基线"
	} else {
		current := t.Base.signals(p.Values)
		p.Reason = t.Base.evidence(current, p.Values)
		switch {
		case current != 0 && t.summary.Active:
			p.State, t.recovering = "异常持续", false
		case current&t.previous != 0:
			p.State = "确认异常"
			t.summary.Active = true
			t.summary.Incidents++
			report.Incidents++
			report.Active++
			report.Events = append(report.Events, Event{
				At: p.At, Since: t.summary.Last.At, Route: t.summary.Route, State: p.State,
				Evidence: t.Base.evidence(current&t.previous, p.Values), Related: related,
			})
		case current != 0:
			p.State = "一次越界"
		case t.summary.Active && t.recovering:
			p.State = "确认恢复"
			t.summary.Active, t.recovering = false, false
			report.Active--
			report.Events = append(report.Events, Event{
				At: p.At, Since: t.since, Route: t.summary.Route, State: p.State,
				Evidence: fmt.Sprintf("连续两窗回到阈值内，P99 %.2f ms，错误率 %.2f%%，QPS %.2f", p.P99Ms, p.ErrorPct, p.QPS),
			})
		case t.summary.Active:
			p.State, t.recovering, t.since = "恢复观察", true, p.At
		default:
			p.State = "正常"
		}
		t.previous = current
	}
	t.remember(p)
}

// Compare only observed, outgoing service edges in the same window. There
// is no request identifier, so a match must never be described as a cause.
func companions(s Snapshot, refs map[Link]*reference, edgeCap int) map[string][]string {
	out := make(map[string][]string)
	for _, e := range s.Edges {
		if e.Count < MinRequests || e.SrcService == "__overflow__" || e.DstService == "__overflow__" {
			continue
		}
		r := refs[e.Link]
		if r == nil {
			if edgeCap > 0 && len(refs) >= edgeCap {
				continue
			}
			r = new(reference)
			refs[e.Link] = r
		}
		v := values(e.Sample, s.WindowSec)
		if r.Base == nil {
			r.learn(v)
			continue
		}
		if m := r.Base.signals(v); m != 0 {
			out[e.SrcService] = append(out[e.SrcService],
				fmt.Sprintf("%s → %s · %s，%s", e.SrcService, e.DstService, e.Protocol, r.Base.evidence(m, v)))
		}
	}
	for _, evidence := range out {
		slices.Sort(evidence)
	}
	return out
}

type analyzer struct {
	report     Report
	routes     map[Route]*track
	edges      map[Link]*reference
	prev       *Window
	eventCap   int
	qualityCap int
	edgeCap    int
}

func (a *analyzer) add(w Window, missingCounters bool) error {
	if err := w.validate(a.prev); err != nil {
		return err
	}
	s, r := w.Snapshot, &a.report
	if r.Windows == 0 {
		r.Start, r.WindowSec, r.Synthetic = s.CapturedAt, s.WindowSec, w.Synthetic
	}
	r.End = s.CapturedAt
	r.Windows++
	issue := quality(w, a.prev)
	if missingCounters {
		issue = "缺少累计丢失或折叠计数"
	}
	var evidence map[string][]string
	if issue == "" {
		evidence = companions(s, a.edges, a.edgeCap)
	}
	rows := make(map[Route]Sample, len(s.Endpoints))
	for _, e := range s.Endpoints {
		if e.Service == "__overflow__" || e.Endpoint == "__overflow__" {
			continue
		}
		rows[e.Route] = e.Sample
		if a.routes[e.Route] == nil {
			a.routes[e.Route] = &track{summary: Summary{Route: e.Route}}
		}
	}
	low, absent := 0, 0
	for key, tr := range a.routes {
		row, ok := rows[key]
		p := Point{At: s.CapturedAt, Count: row.Count, Values: values(row, s.WindowSec), Reason: issue}
		if !ok {
			absent++
			p.Reason = "端点未出现"
		} else if row.Count < MinRequests {
			low++
			tr.summary.LowSamples++
			p.Reason = fmt.Sprintf("仅 %d 次请求", row.Count)
		}
		tr.step(p, evidence[key.Service], r)
	}
	var notes []string
	if issue != "" {
		notes = append(notes, issue)
	}
	if len(rows) == 0 {
		notes = append(notes, "无可用端点")
	} else if absent > 0 {
		notes = append(notes, fmt.Sprintf("%d 个端点缺测", absent))
	}
	if low > 0 {
		notes = append(notes, fmt.Sprintf("%d 个端点不足 %d 次请求", low, MinRequests))
	}
	if len(notes) != 0 {
		r.Quality = append(r.Quality, QualityNote{s.CapturedAt, strings.Join(notes, "，")})
	}
	if a.eventCap > 0 && len(r.Events) > a.eventCap {
		excess := len(r.Events) - a.eventCap
		copy(r.Events, r.Events[excess:])
		clear(r.Events[a.eventCap:])
		r.Events = r.Events[:a.eventCap]
	}
	if a.qualityCap > 0 && len(r.Quality) > a.qualityCap {
		excess := len(r.Quality) - a.qualityCap
		copy(r.Quality, r.Quality[excess:])
		clear(r.Quality[a.qualityCap:])
		r.Quality = r.Quality[:a.qualityCap]
	}
	a.prev = &w
	return nil
}

func earlier(a, b Route) int {
	if a.Service != b.Service {
		return strings.Compare(a.Service, b.Service)
	}
	if a.Protocol != b.Protocol {
		return strings.Compare(a.Protocol, b.Protocol)
	}
	return strings.Compare(a.Endpoint, b.Endpoint)
}

func (a *analyzer) finish() Report {
	r := a.report
	for _, tr := range a.routes {
		tr.summary.Trained, tr.summary.Baseline = len(tr.Training), tr.Base
		if tr.Base != nil {
			r.Ready++
		}
		r.Endpoints = append(r.Endpoints, tr.summary)
	}
	slices.SortFunc(r.Endpoints, func(x, y Summary) int {
		switch {
		case x.Active && !y.Active:
			return -1
		case !x.Active && y.Active:
			return 1
		case x.Incidents != y.Incidents:
			return y.Incidents - x.Incidents
		case x.Trained != y.Trained:
			return y.Trained - x.Trained
		}
		return earlier(x.Route, y.Route)
	})
	slices.SortFunc(r.Events, func(x, y Event) int {
		if !x.At.Equal(y.At) {
			return x.At.Compare(y.At)
		}
		return earlier(x.Route, y.Route)
	})
	if len(r.Endpoints) > 0 {
		tr := a.routes[r.Endpoints[0].Route]
		r.Trend = append(tr.trend[tr.next:], tr.trend[:tr.next]...)
	}
	return r
}

// Analyze reads one JSON object per line, retaining only the recent trend
// per route plus the event and data-quality history. All times are UTC.
func Analyze(input io.Reader) (Report, error) {
	a := analyzer{routes: make(map[Route]*track), edges: make(map[Link]*reference)}
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 64*1024), 16*1024*1024)
	line := 0
	for scan.Scan() {
		line++
		b := bytes.TrimSpace(scan.Bytes())
		if len(b) == 0 {
			continue
		}
		// Distinguish missing counters from measured zeroes.
		var row struct {
			Snapshot struct {
				Snapshot
				Overflow *uint64 `json:"CardinalityOverflows"`
			}
			Ring      *uint64 `json:"ringbuf_drops"`
			Map       *uint64 `json:"map_full_drops"`
			Streams   *uint64 `json:"stream_overflows"`
			Synthetic bool
		}
		if err := json.Unmarshal(b, &row); err != nil {
			return Report{}, fmt.Errorf("第 %d 行解析失败，%w", line, err)
		}
		w := Window{Snapshot: row.Snapshot.Snapshot, Synthetic: row.Synthetic}
		w.Snapshot.CapturedAt = w.Snapshot.CapturedAt.UTC()
		missing := row.Ring == nil || row.Map == nil || row.Streams == nil || row.Snapshot.Overflow == nil
		if !missing {
			w.RingbufDrops, w.MapFullDrops, w.StreamOverflows, w.Snapshot.CardinalityOverflows = *row.Ring, *row.Map, *row.Streams, *row.Snapshot.Overflow
		}
		if err := a.add(w, missing); err != nil {
			return Report{}, fmt.Errorf("第 %d 行，%w", line, err)
		}
	}
	if err := scan.Err(); err != nil {
		return Report{}, fmt.Errorf("第 %d 行读取失败，%w", line+1, err)
	}
	if a.report.Windows == 0 {
		return Report{}, fmt.Errorf("未读到窗口快照")
	}
	return a.finish(), nil
}
