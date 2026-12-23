package diagnosis

import (
	"fmt"
	"sync"
)

// OnlineStatus summarizes live anomaly detection state for TUI and Prometheus.
type OnlineStatus struct {
	Windows         int
	Ready           int
	ActiveIncidents int
	TotalIncidents  int
	LatestEvent     *Event
	Headline        string
}

// MaxOnlineHistory bounds Events and Quality ring retention for live streaming.
const MaxOnlineHistory = 1024

// MaxOnlineEdges bounds companion edge baseline tracking for live streaming.
const MaxOnlineEdges = 2048

// StreamAnalyzer wraps the incremental analyzer for real-time window ingestion.
type StreamAnalyzer struct {
	mu sync.RWMutex
	a  analyzer
}

func NewStreamAnalyzer() *StreamAnalyzer {
	return &StreamAnalyzer{
		a: analyzer{
			routes:     make(map[Route]*track),
			edges:      make(map[Link]*reference),
			eventCap:   MaxOnlineHistory,
			qualityCap: MaxOnlineHistory,
			edgeCap:    MaxOnlineEdges,
		},
	}
}

// Push feeds one completed L7 window into the incremental baseline/incident engine.
func (s *StreamAnalyzer) Push(w Window) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.a.add(w, false)
}

func (s *StreamAnalyzer) Status() OnlineStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ready := 0
	for _, tr := range s.a.routes {
		if tr.Base != nil {
			ready++
		}
	}

	st := OnlineStatus{
		Windows:         s.a.report.Windows,
		Ready:           ready,
		ActiveIncidents: s.a.report.Active,
		TotalIncidents:  s.a.report.Incidents,
	}

	if n := len(s.a.report.Events); n > 0 {
		latest := s.a.report.Events[n-1]
		st.LatestEvent = &latest
		if st.ActiveIncidents > 0 {
			// Prefer the newest alert from an endpoint that is still active
			// rather than a later recovery event from a different endpoint.
			found := false
			for i := n - 1; i >= 0; i-- {
				ev := s.a.report.Events[i]
				if ev.State == "确认异常" {
					if tr := s.a.routes[ev.Route]; tr != nil && tr.summary.Active {
						st.Headline = fmt.Sprintf("%s %s (%s): %s", ev.Route.Service, ev.Route.Endpoint, ev.State, ev.Evidence)
						found = true
						break
					}
				}
			}
			if !found {
				for _, tr := range s.a.routes {
					if tr.summary.Active {
						st.Headline = fmt.Sprintf("%s %s (异常持续): %s", tr.summary.Route.Service, tr.summary.Route.Endpoint, tr.summary.Last.Reason)
						found = true
						break
					}
				}
			}
			if !found {
				st.Headline = fmt.Sprintf("%s %s (%s): %s", latest.Route.Service, latest.Route.Endpoint, latest.State, latest.Evidence)
			}
		}
	} else if st.ActiveIncidents > 0 {
		for _, tr := range s.a.routes {
			if tr.summary.Active {
				st.Headline = fmt.Sprintf("%s %s (异常持续): %s", tr.summary.Route.Service, tr.summary.Route.Endpoint, tr.summary.Last.Reason)
				break
			}
		}
	}
	return st
}
