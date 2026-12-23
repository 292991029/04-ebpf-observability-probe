package diagnosis

import "testing"

func TestStreamAnalyzer_IncidentAndRecovery(t *testing.T) {
	sa := NewStreamAnalyzer()
	windows := DemoWindows(true)
	sawActive := false

	for _, w := range windows {
		if err := sa.Push(w); err != nil {
			t.Fatalf("Push failed: %v", err)
		}
		st := sa.Status()
		if st.ActiveIncidents > 0 {
			sawActive = true
			if st.Headline == "" {
				t.Fatalf("expected non-empty headline during active incident")
			}
		}
	}

	final := sa.Status()
	if !sawActive {
		t.Fatalf("expected to observe at least one active incident")
	}
	if final.ActiveIncidents != 0 || final.TotalIncidents != 1 || final.Windows != len(windows) {
		t.Fatalf("unexpected final status: %+v", final)
	}
}
