package diagnosis

import (
	_ "embed"
	"html/template"
	"io"
	"math"
)

//go:embed report.gohtml
var page string

var reportPage = template.Must(template.New("report").Funcs(template.FuncMap{
	"training": func() int { return TrainingWindows },
	"minimum":  func() uint64 { return MinRequests },
}).Parse(page))

type bar struct {
	Point
	X, Y, W, H float64
	Class      string
}

type chart struct {
	Max, Limit float64
	Bars       []bar
}

func (r Report) Chart() chart {
	var c chart
	if len(r.Trend) == 0 {
		return c
	}
	limit := 0.0
	if b := r.Endpoints[0].Baseline; b != nil {
		limit = b.Upper.P99Ms
	}
	c.Max = limit
	for _, p := range r.Trend {
		c.Max = max(c.Max, p.P99Ms)
	}
	c.Max = max(1, math.Ceil(c.Max*1.12))
	c.Limit = 170 - 170*limit/c.Max
	width := 900 / float64(len(r.Trend))
	for i, p := range r.Trend {
		class := "ok"
		switch p.State {
		case "学习基线":
			class = "learn"
		case "可信度低":
			class = "low"
		case "确认异常", "异常持续", "一次越界":
			class = "alert"
		}
		h := max(2, 170*p.P99Ms/c.Max)
		c.Bars = append(c.Bars, bar{p, (float64(i) + .13) * width, 170 - h, .74 * width, h, class})
	}
	return c
}

func (r Report) HTML(out io.Writer) error {
	return reportPage.Execute(out, r)
}
