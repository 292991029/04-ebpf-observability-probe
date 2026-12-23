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

// StreamAnalyzer wraps the incremental analyzer for real-time window ingestion.
type StreamAnalyzer struct {
	mu sync.RWMutex
	a  analyzer
}

func NewStreamAnalyzer() *StreamAnalyzer {
	return &StreamAnalyzer{
		a: analyzer{
			routes: make(map[Route]*track),
			edges:  make(map[Link]*reference),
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
		ev := s.a.report.Events[n-1]
		st.LatestEvent = &ev
		if st.ActiveIncidents > 0 {
			st.Headline = fmt.Sprintf("%s %s (%s): %s", ev.Route.Service, ev.Route.Endpoint, ev.State, ev.Evidence)
		}
	}
	return st
}
