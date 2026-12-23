package diagnosis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func demoRows(t *testing.T, normal bool) []Window {
	t.Helper()
	var input bytes.Buffer
	if err := Demo(&input, normal); err != nil {
		t.Fatal(err)
	}
	var rows []Window
	dec := json.NewDecoder(&input)
	for dec.More() {
		var w Window
		if err := dec.Decode(&w); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, w)
	}
	return rows
}

func analyzeRows(t *testing.T, rows []Window) Report {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, w := range rows {
		if err := enc.Encode(w); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Analyze(&b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDemoTimeline(t *testing.T) {
	rows := demoRows(t, false)
	r := analyzeRows(t, rows)
	if !r.Synthetic || r.Incidents != 1 || r.Active != 0 || r.Ready != 2 || len(r.Events) != 2 || len(r.Quality) != 2 {
		t.Fatal(r.Text())
	}
	if b := r.Endpoints[0].Baseline; b.Median.P99Ms != 12 || b.Upper.P99Ms != 19.2 || b.Upper.ErrorPct != 2.2 || b.LowQPS != 50 || b.Upper.QPS != 150 {
		t.Fatalf("unexpected baseline %+v", b)
	}
	first, recovery := r.Events[0], r.Events[1]
	if first.At != rows[11].Snapshot.CapturedAt || first.Since != rows[10].Snapshot.CapturedAt || recovery.At != rows[15].Snapshot.CapturedAt {
		t.Fatal(r.Events)
	}
	if len(first.Related) != 1 || !strings.Contains(first.Related[0], "orders-db") || !strings.Contains(first.Evidence, "7.00%") {
		t.Fatal(first)
	}
	if !strings.Contains(r.Quality[0].Reason, "+23") || r.Trend[8].State != "可信度低" || r.Trend[9].State != "正常" || r.Trend[17].State != "可信度低" {
		t.Fatal(r.Quality)
	}
}

func TestNormalControlAndTraining(t *testing.T) {
	rows := demoRows(t, true)
	r := analyzeRows(t, rows)
	if r.Ready != 2 || len(r.Events) != 0 || len(r.Quality) != 0 || r.Incidents != 0 {
		t.Fatal(r.Text())
	}
	rows[2].Snapshot.Endpoints[0].P99Ms = 1000
	r = analyzeRows(t, rows[:7])
	if r.Ready != 0 || !strings.Contains(r.Status(), "不足") {
		t.Fatal(r.Text())
	}
	r = analyzeRows(t, rows)
	if r.Endpoints[1].Baseline.Median.P99Ms != 12 || r.Incidents != 0 {
		t.Fatal(r.Text())
	}
}

func TestDropsAndMissingDataCannotConfirmOrRecover(t *testing.T) {
	rows := demoRows(t, false)
	rows[11].MapFullDrops = 1
	if r := analyzeRows(t, rows[:12]); r.Incidents != 0 || !strings.Contains(r.Quality[1].Reason, "映射表") {
		t.Fatal(r.Text())
	}
	rows = demoRows(t, false)
	rows[14].Snapshot.Endpoints = nil
	if r := analyzeRows(t, rows[:16]); r.Active != 1 || r.Endpoints[0].Last.State != "恢复观察" {
		t.Fatal(r.Text())
	}
	if r := analyzeRows(t, rows[:17]); r.Active != 0 || r.Events[1].At != rows[16].Snapshot.CapturedAt {
		t.Fatal(r.Text())
	}
	rows = demoRows(t, false)
	rows[15].StreamOverflows = 4
	rows[15].Snapshot.CardinalityOverflows = 77
	if r := analyzeRows(t, rows[:17]); r.Active != 1 || !strings.Contains(r.Quality[1].Reason, "+77") || !strings.Contains(r.Quality[2].Reason, "重置") {
		t.Fatal(r.Text())
	}
}

func TestRequireSameSignalInConsecutiveWindows(t *testing.T) {
	rows := demoRows(t, true)
	rows[8].Snapshot.Endpoints[0].Count = 400
	rows[9].Snapshot.Endpoints[0].Count = 2000
	rows[10].Snapshot.Endpoints[0].Errors = 40
	rows[11].Snapshot.Endpoints[0].Count = 2000
	rows[12].Snapshot.Endpoints[0].Count = 2000
	if r := analyzeRows(t, rows); r.Incidents != 1 || r.Events[0].At != rows[12].Snapshot.CapturedAt || !strings.Contains(r.Events[0].Evidence, "QPS") {
		t.Fatal(r.Text())
	}
	r := analyzeRows(t, append(rows[:12], rows[13:]...))
	if len(r.Quality) != 1 || r.Incidents != 0 || !strings.Contains(r.Quality[0].Reason, "20 秒") {
		t.Fatal(r.Text())
	}
}

func TestInputErrorsAndMissingCounters(t *testing.T) {
	rows := demoRows(t, true)
	first, _ := json.Marshal(rows[0])
	for name, change := range map[string]func(*Window){
		"order":     func(w *Window) { w.Snapshot.CapturedAt = rows[0].Snapshot.CapturedAt },
		"length":    func(w *Window) { w.Snapshot.WindowSec++ },
		"duplicate": func(w *Window) { w.Snapshot.Endpoints = append(w.Snapshot.Endpoints, w.Snapshot.Endpoints[0]) },
		"stats":     func(w *Window) { w.Snapshot.Endpoints[0].Errors = 2000 },
		"source":    func(w *Window) { w.Synthetic = false },
	} {
		t.Run(name, func(t *testing.T) {
			w := demoRows(t, true)[1]
			change(&w)
			next, _ := json.Marshal(w)
			if _, err := Analyze(strings.NewReader(fmt.Sprintf("%s\n%s", first, next))); err == nil || !strings.Contains(err.Error(), "第 2 行") {
				t.Fatalf("bad error %v", err)
			}
		})
	}
	for _, input := range []string{"", "{}", "{"} {
		if _, err := Analyze(strings.NewReader(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	partial := bytes.ReplaceAll(first, []byte("ringbuf_drops"), []byte("omitted"))
	if r, err := Analyze(bytes.NewReader(partial)); err != nil || r.Endpoints[0].Trained != 0 || len(r.Quality) != 1 {
		t.Fatalf("missing quality warning %v %v", r, err)
	}
}

func TestRecentTrendAndEscaping(t *testing.T) {
	w := demoRows(t, true)[0]
	w.Snapshot.Endpoints = w.Snapshot.Endpoints[:1]
	w.Snapshot.Endpoints[0].Endpoint = "<script>alert(1)</script>"
	w.Synthetic = false
	var rows []Window
	for i := 0; i < trendLimit+3; i++ {
		w.Snapshot.CapturedAt = w.Snapshot.CapturedAt.Add(10 * time.Second)
		rows = append(rows, w)
	}
	r := analyzeRows(t, rows)
	if r.Synthetic || len(r.Trend) != trendLimit || r.Trend[0].At != rows[3].Snapshot.CapturedAt || r.Trend[trendLimit-1].At != r.End {
		t.Fatal("wrong trend")
	}
	var out bytes.Buffer
	if err := r.HTML(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "<script>") || !strings.Contains(out.String(), "&lt;script&gt;") || strings.Contains(out.String(), "ZgotmplZ") {
		t.Fatal("invalid HTML escaping")
	}
}

func TestOfflineExampleMatchesDemo(t *testing.T) {
	fixture := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile("../../examples/diagnosis/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	}
	var buf bytes.Buffer
	if err := Demo(&buf, false); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), fixture("windows.jsonl")) {
		t.Fatal("regenerate windows.jsonl")
	}
	r, err := Analyze(&buf)
	if err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := r.HTML(&buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(buf.Bytes(), []byte("\r\n"), []byte("\n")), fixture("report.html")) {
		t.Fatal("regenerate report.html")
	}
}
