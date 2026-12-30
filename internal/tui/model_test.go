package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
)

type mockProvider struct {
	snap   aggregator.Snapshot
	health HealthSnapshot
}

func (m mockProvider) AggSnapshot(time.Time) aggregator.Snapshot { return m.snap }
func (m mockProvider) HealthSnapshot() HealthSnapshot            { return m.health }

func TestModel_TabsSortPauseFilterAndRender(t *testing.T) {
	now := time.Unix(1000, 0)
	p := mockProvider{
		snap: aggregator.Snapshot{
			WindowSec: 10,
			Endpoints: []aggregator.EndpointStat{
				{Service: "nginx", Protocol: "HTTPS", Endpoint: "/fast", QPS: 100, P50Ms: 1.0, P95Ms: 2.0, P99Ms: 3.0},
				{Service: "mysql", Protocol: "MYSQL", Endpoint: "SELECT * FROM orders", QPS: 10, P50Ms: 8.0, P95Ms: 20.0, P99Ms: 60.0},
			},
			Edges: []aggregator.EdgeStat{
				{SrcService: "nginx", DstService: "mysql", Protocol: "MYSQL", QPS: 10, P99Ms: 60.0},
			},
			RecentTxns: []aggregator.LiveTxn{
				{Time: now, Protocol: "HTTPS", Service: "nginx", Method: "GET", Endpoint: "/fast", StatusCode: 200, LatencyMs: 1.5},
			},
			SlowItems: []aggregator.LiveTxn{
				{Time: now, Protocol: "MYSQL", Service: "mysql", Endpoint: "SELECT * FROM orders", LatencyMs: 85.0},
			},
			HotKeys: []aggregator.HotKeyStat{
				{Service: "redis", Endpoint: "GET user:*", Count: 55, QPS: 5.5},
			},
		},
		health: HealthSnapshot{
			KernelInfo:      "Kernel 6.8",
			TLSLibs:         []string{"/lib/x86_64-linux-gnu/libssl.so.3"},
			ActiveConns:     4,
			RingbufDrops:    0,
			ActiveIncidents: 1,
			LatestAlert:     "nginx /fast: P99 45ms > 20ms",
		},
	}

	m := NewModel(p)
	view := m.View()
	if !view.AltScreen {
		t.Fatalf("expected AltScreen=true on bubbletea v2 View")
	}
	if !strings.Contains(view.Content, "/fast") || !strings.Contains(view.Content, "TLS: ON (1 libs)") || !strings.Contains(view.Content, "[ALERT] nginx /fast") {
		t.Fatalf("overview view missing expected fields:\n%s", view.Content)
	}

	// Switch to Tab 2 (Live Traffic).
	next, _ := m.Update(tea.KeyPressMsg{Code: '2', Text: "2"})
	m = next.(Model)
	if !strings.Contains(m.View().Content, "15:04:05") && !strings.Contains(m.View().Content, "HTTPS") {
		t.Fatalf("live view missing transaction:\n%s", m.View().Content)
	}

	// Switch to Tab 3 (Slow SQL / Hot Keys).
	next, _ = m.Update(tea.KeyPressMsg{Code: '3', Text: "3"})
	m = next.(Model)
	if !strings.Contains(m.View().Content, "SELECT * FROM orders") || !strings.Contains(m.View().Content, "GET user:*") {
		t.Fatalf("slow/hot view missing expected data:\n%s", m.View().Content)
	}

	// Switch to Tab 4 (Topology).
	next, _ = m.Update(tea.KeyPressMsg{Code: '4', Text: "4"})
	m = next.(Model)
	if !strings.Contains(m.View().Content, "nginx") || !strings.Contains(m.View().Content, "mysql") {
		t.Fatalf("topology view missing expected edge:\n%s", m.View().Content)
	}

	// Toggle pause and sort.
	next, _ = m.Update(tea.KeyPressMsg{Code: 'p', Text: "p"})
	m = next.(Model)
	if !m.paused {
		t.Fatalf("expected paused=true")
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: 's', Text: "s"})
	m = next.(Model)
	if m.sortMode != SortByP99 {
		t.Fatalf("expected SortByP99, got %v", m.sortMode)
	}

	// Quit returns tea.Quit command.
	_, cmd := m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	if cmd == nil {
		t.Fatalf("expected non-nil quit cmd")
	}
}

func TestTruncateUTF8AndSanitizeANSI(t *testing.T) {
	got := truncate("你好世界这是一个很长的标题", 8)
	if got != "你好世界这..." {
		t.Fatalf("UTF-8 truncate = %q, want %q", got, "你好世界这...")
	}
	cleaned := sanitizeText("\x1b[31mred\x1b[0m\r\nline\x1b]0;title\x07")
	if strings.Contains(cleaned, "\x1b") || strings.Contains(cleaned, "\r") || strings.Contains(cleaned, "\n") {
		t.Fatalf("ANSI/control chars leaked: %q", cleaned)
	}
}

func TestRenderSlowHot_FilterBeforeTop6(t *testing.T) {
	var hot []aggregator.HotKeyStat
	for i := 0; i < 8; i++ {
		hot = append(hot, aggregator.HotKeyStat{Service: "redis", Endpoint: "GET other:*", Count: uint64(100 - i), QPS: 10})
	}
	hot = append(hot, aggregator.HotKeyStat{Service: "redis", Endpoint: "GET target:*", Count: 1, QPS: 0.1})

	m := NewModel(mockProvider{
		snap: aggregator.Snapshot{WindowSec: 10, HotKeys: hot},
	})
	m.activeTab = TabSlowHot
	m.filter = "target"
	content := m.View().Content
	if !strings.Contains(content, "GET target:*") {
		t.Fatalf("expected filtered hot key ranked below top 6 to appear:\n%s", content)
	}
}
