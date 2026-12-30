package tui

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
)

var reANSI = regexp.MustCompile("\x1b(?:\\[[0-9;?]*[ -/]*[@-~]|\\][^\\x07\\x1b]*(?:\\x07|\x1b\\\\))")

const refreshInterval = 250 * time.Millisecond

type Tab int

const (
	TabOverview Tab = iota
	TabLive
	TabSlowHot
	TabTopology
	tabCount
)

type SortMode int

const (
	SortByQPS SortMode = iota
	SortByP99
	SortByErr
	sortModeCount
)

func (s SortMode) String() string {
	switch s {
	case SortByP99:
		return "p99"
	case SortByErr:
		return "ERR%"
	default:
		return "QPS"
	}
}

type HealthSnapshot struct {
	KernelInfo      string
	TLSLibs         []string
	ActiveConns     int
	RingbufDrops    uint64
	MapFullDrops    uint64
	EventsEmitted   uint64
	StreamOverflows uint64
	CardOverflows   uint64
	ActiveIncidents int
	LatestAlert     string
}

type SnapshotProvider interface {
	AggSnapshot(now time.Time) aggregator.Snapshot
	HealthSnapshot() HealthSnapshot
}

type tickMsg time.Time

func tickCmd() tea.Cmd {
	return tea.Tick(refreshInterval, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

type Model struct {
	provider  SnapshotProvider
	snap      aggregator.Snapshot
	health    HealthSnapshot
	activeTab Tab
	sortMode  SortMode
	paused    bool
	searching bool
	filter    string
	width     int
	height    int
}

func NewModel(provider SnapshotProvider) Model {
	m := Model{
		provider: provider,
		width:    96,
		height:   28,
	}
	if provider != nil {
		m.snap = provider.AggSnapshot(time.Now())
		m.health = provider.HealthSnapshot()
	}
	return m
}

func (m Model) Init() tea.Cmd {
	return tickCmd()
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tickMsg:
		if !m.paused && m.provider != nil {
			m.snap = m.provider.AggSnapshot(time.Time(msg))
			m.health = m.provider.HealthSnapshot()
		}
		return m, tickCmd()

	case tea.KeyPressMsg:
		key := msg.String()
		if m.searching {
			switch key {
			case "esc", "enter":
				m.searching = false
			case "backspace":
				if runes := []rune(m.filter); len(runes) > 0 {
					m.filter = string(runes[:len(runes)-1])
				}
			case "ctrl+c":
				return m, tea.Quit
			default:
				if utf8.RuneCountInString(key) == 1 {
					r, _ := utf8.DecodeRuneInString(key)
					if unicode.IsPrint(r) {
						m.filter += key
					}
				}
			}
			return m, nil
		}

		switch key {
		case "ctrl+c", "q":
			return m, tea.Quit
		case "tab":
			m.activeTab = (m.activeTab + 1) % tabCount
		case "1":
			m.activeTab = TabOverview
		case "2":
			m.activeTab = TabLive
		case "3":
			m.activeTab = TabSlowHot
		case "4":
			m.activeTab = TabTopology
		case "p":
			m.paused = !m.paused
		case "s":
			m.sortMode = (m.sortMode + 1) % sortModeCount
		case "/":
			m.searching = true
		}
	}
	return m, nil
}

func (m Model) View() tea.View {
	var b strings.Builder

	tlsStatus := "OFF"
	if len(m.health.TLSLibs) > 0 {
		tlsStatus = fmt.Sprintf("ON (%d libs)", len(m.health.TLSLibs))
	}
	pauseTag := ""
	if m.paused {
		pauseTag = " [PAUSED]"
	}

	line := strings.Repeat("-", 94)
	fmt.Fprintf(&b, "+%s+\n", line)
	fmt.Fprintf(&b, "| mini-pixie | %s | TLS: %s | Conns: %d | Drop: %d | Alerts: %d | Sort: %s%s\n",
		fallback(sanitizeText(m.health.KernelInfo), "Linux eBPF"),
		tlsStatus,
		m.health.ActiveConns,
		m.health.RingbufDrops,
		m.health.ActiveIncidents,
		m.sortMode,
		pauseTag,
	)

	tabs := []string{"1 Overview (RED)", "2 Live Traffic", "3 Slow SQL/Hot Keys", "4 Topology"}
	var tabRow []string
	for i, label := range tabs {
		if Tab(i) == m.activeTab {
			tabRow = append(tabRow, "["+label+"]")
		} else {
			tabRow = append(tabRow, " "+label+" ")
		}
	}
	fmt.Fprintf(&b, "| %s\n", strings.Join(tabRow, "  "))
	fmt.Fprintf(&b, "+%s+\n", line)

	if m.health.ActiveIncidents > 0 && m.health.LatestAlert != "" {
		fmt.Fprintf(&b, "| [ALERT] %s\n", truncate(m.health.LatestAlert, 84))
		fmt.Fprintf(&b, "+%s+\n", line)
	}

	if m.searching || m.filter != "" {
		cursor := ""
		if m.searching {
			cursor = "_"
		}
		fmt.Fprintf(&b, "| Filter: %s%s\n", sanitizeText(m.filter), cursor)
		fmt.Fprintf(&b, "+%s+\n", line)
	}

	switch m.activeTab {
	case TabOverview:
		m.renderOverview(&b)
	case TabLive:
		m.renderLive(&b)
	case TabSlowHot:
		m.renderSlowHot(&b)
	case TabTopology:
		m.renderTopology(&b)
	}

	fmt.Fprintf(&b, "+%s+\n", line)
	fmt.Fprintf(&b, "| [Tab/1-4] Switch  [p] Pause  [s] Sort(%s)  [/] Filter  [q] Quit\n", m.sortMode)
	fmt.Fprintf(&b, "+%s+\n", line)

	v := tea.NewView(b.String())
	v.AltScreen = true
	return v
}

func (m Model) matchesFilter(parts ...string) bool {
	if m.filter == "" {
		return true
	}
	q := strings.ToLower(m.filter)
	for _, p := range parts {
		if strings.Contains(strings.ToLower(p), q) {
			return true
		}
	}
	return false
}

func (m Model) renderOverview(b *strings.Builder) {
	fmt.Fprintf(b, "| %-16s %-6s %-30s %7s %6s %7s %7s %7s\n",
		"SERVICE", "PROTO", "ENDPOINT", "QPS", "ERR%", "p50", "p95", "p99")

	rows := make([]aggregator.EndpointStat, 0, len(m.snap.Endpoints))
	for _, ep := range m.snap.Endpoints {
		if m.matchesFilter(ep.Service, ep.Protocol, ep.Endpoint) {
			rows = append(rows, ep)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		switch m.sortMode {
		case SortByP99:
			return rows[i].P99Ms > rows[j].P99Ms
		case SortByErr:
			return rows[i].ErrRatePct > rows[j].ErrRatePct
		default:
			return rows[i].QPS > rows[j].QPS
		}
	})

	if len(rows) == 0 {
		fmt.Fprintf(b, "| (no matching traffic in last %ds window)\n", max(m.snap.WindowSec, 1))
		return
	}
	for i, ep := range rows {
		if i >= 18 {
			break
		}
		fmt.Fprintf(b, "| %-16s %-6s %-30s %7.1f %5.1f%% %6.1fms %6.1fms %6.1fms\n",
			truncate(ep.Service, 16),
			truncate(ep.Protocol, 6),
			truncate(ep.Endpoint, 30),
			ep.QPS,
			ep.ErrRatePct,
			ep.P50Ms,
			ep.P95Ms,
			ep.P99Ms,
		)
	}
}

func (m Model) renderLive(b *strings.Builder) {
	fmt.Fprintf(b, "| %-12s %-6s %-16s %-7s %-30s %-6s %8s\n",
		"TIME", "PROTO", "SERVICE", "METHOD", "ENDPOINT", "STATUS", "LATENCY")

	shown := 0
	for i := len(m.snap.RecentTxns) - 1; i >= 0 && shown < 18; i-- {
		tx := m.snap.RecentTxns[i]
		if !m.matchesFilter(tx.Service, tx.Protocol, tx.Method, tx.Endpoint) {
			continue
		}
		shown++
		fmt.Fprintf(b, "| %-12s %-6s %-16s %-7s %-30s %-6d %6.2fms\n",
			tx.Time.Format("15:04:05.000"),
			truncate(tx.Protocol, 6),
			truncate(tx.Service, 16),
			truncate(tx.Method, 7),
			truncate(tx.Endpoint, 30),
			tx.StatusCode,
			tx.LatencyMs,
		)
	}
	if shown == 0 {
		fmt.Fprintln(b, "| (no live transactions captured yet)")
	}
}

func (m Model) renderSlowHot(b *strings.Builder) {
	fmt.Fprintf(b, "| -- Slow SQL / Errors (%d) --\n", len(m.snap.SlowItems))
	fmt.Fprintf(b, "| %-12s %-6s %-14s %-38s %8s\n", "TIME", "PROTO", "SERVICE", "QUERY/ENDPOINT", "LATENCY")
	shownSlow := 0
	for i := len(m.snap.SlowItems) - 1; i >= 0 && shownSlow < 8; i-- {
		it := m.snap.SlowItems[i]
		if !m.matchesFilter(it.Service, it.Protocol, it.Endpoint) {
			continue
		}
		shownSlow++
		fmt.Fprintf(b, "| %-12s %-6s %-14s %-38s %6.2fms\n",
			it.Time.Format("15:04:05.000"),
			truncate(it.Protocol, 6),
			truncate(it.Service, 14),
			truncate(it.Endpoint, 38),
			it.LatencyMs,
		)
	}
	if shownSlow == 0 {
		fmt.Fprintln(b, "| (no slow SQL or MySQL errors)")
	}

	hot := make([]aggregator.HotKeyStat, 0, len(m.snap.HotKeys))
	for _, hk := range m.snap.HotKeys {
		if m.matchesFilter(hk.Service, hk.Endpoint) {
			hot = append(hot, hk)
		}
	}
	fmt.Fprintf(b, "| -- Redis Hot Keys (%d) --\n", len(hot))
	sort.Slice(hot, func(i, j int) bool { return hot[i].Count > hot[j].Count })
	for i, hk := range hot {
		if i >= 6 {
			break
		}
		fmt.Fprintf(b, "| %-16s %-44s count=%-6d qps=%.1f\n",
			truncate(hk.Service, 16),
			truncate(hk.Endpoint, 44),
			hk.Count,
			hk.QPS,
		)
	}
}

func (m Model) renderTopology(b *strings.Builder) {
	fmt.Fprintf(b, "| %-18s -> %-18s %-6s %7s %6s %8s\n",
		"SOURCE", "TARGET", "PROTO", "QPS", "ERR%", "p99")
	edges := make([]aggregator.EdgeStat, 0, len(m.snap.Edges))
	for _, e := range m.snap.Edges {
		if m.matchesFilter(e.SrcService, e.DstService, e.Protocol) {
			edges = append(edges, e)
		}
	}
	sort.Slice(edges, func(i, j int) bool { return edges[i].QPS > edges[j].QPS })
	if len(edges) == 0 {
		fmt.Fprintln(b, "| (no service edges in current window)")
		return
	}
	for i, e := range edges {
		if i >= 18 {
			break
		}
		fmt.Fprintf(b, "| %-18s -> %-18s %-6s %7.1f %5.1f%% %6.1fms\n",
			truncate(e.SrcService, 18),
			truncate(e.DstService, 18),
			truncate(e.Protocol, 6),
			e.QPS,
			e.ErrRatePct,
			e.P99Ms,
		)
	}
}

func Run(ctx context.Context, provider SnapshotProvider) error {
	p := tea.NewProgram(NewModel(provider))
	go func() {
		<-ctx.Done()
		p.Quit()
	}()
	_, err := p.Run()
	return err
}

func sanitizeText(s string) string {
	s = reANSI.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\x1b' || unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncate(s string, maxLen int) string {
	s = sanitizeText(s)
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 0 {
		return ""
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

func fallback(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
