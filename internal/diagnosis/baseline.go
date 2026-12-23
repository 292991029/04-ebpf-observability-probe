package diagnosis

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

const (
	TrainingWindows = 8
	MinRequests     = 100
)

type Values struct {
	P99Ms, ErrorPct, QPS float64
}

func values(s Sample, seconds int) Values {
	if s.Count == 0 {
		return Values{}
	}
	return Values{s.P99Ms, 100 * float64(s.Errors) / float64(s.Count), float64(s.Count) / float64(seconds)}
}

type Baseline struct {
	Median Values
	Upper  Values
	LowQPS float64
}

// Freeze a robust reference. An incident cannot increase its own threshold.
type reference struct {
	Training []Values
	Base     *Baseline
}

func median(xs []float64) float64 {
	slices.Sort(xs)
	n := len(xs)
	return (xs[(n-1)/2] + xs[n/2]) / 2
}

func limits(xs []float64, relative, absolute float64) (float64, float64) {
	m := median(xs)
	for i, v := range xs {
		xs[i] = math.Abs(v - m)
	}
	return m, max(relative*m, absolute, 6*median(xs))
}

func (r *reference) learn(v Values) {
	r.Training = append(r.Training, v)
	if len(r.Training) != TrainingWindows {
		return
	}
	var lat, errRate, qps []float64
	for _, row := range r.Training {
		lat = append(lat, row.P99Ms)
		errRate = append(errRate, row.ErrorPct)
		qps = append(qps, row.QPS)
	}
	p, pd := limits(lat, 0.6, 5)
	e, ed := limits(errRate, 0, 2)
	q, qd := limits(qps, 0.5, 0)
	r.Base = &Baseline{Median: Values{p, e, q}, Upper: Values{p + pd, e + ed, q + qd}, LowQPS: max(0, q-qd)}
}

type signal uint8

const (
	slow signal = 1 << iota
	errorsUp
	busy
	quiet
)

func (b Baseline) signals(v Values) signal {
	var mask signal
	if v.P99Ms > b.Upper.P99Ms {
		mask |= slow
	}
	if v.ErrorPct > b.Upper.ErrorPct {
		mask |= errorsUp
	}
	if v.QPS > b.Upper.QPS {
		mask |= busy
	}
	if v.QPS < b.LowQPS {
		mask |= quiet
	}
	return mask
}

func (b Baseline) evidence(mask signal, v Values) string {
	var reasons []string
	if mask&slow != 0 {
		reasons = append(reasons, fmt.Sprintf("P99 %.2f > %.2f ms", v.P99Ms, b.Upper.P99Ms))
	}
	if mask&errorsUp != 0 {
		reasons = append(reasons, fmt.Sprintf("错误率 %.2f%% > %.2f%%", v.ErrorPct, b.Upper.ErrorPct))
	}
	if mask&busy != 0 {
		reasons = append(reasons, fmt.Sprintf("QPS %.2f > %.2f", v.QPS, b.Upper.QPS))
	}
	if mask&quiet != 0 {
		reasons = append(reasons, fmt.Sprintf("QPS %.2f < %.2f", v.QPS, b.LowQPS))
	}
	return strings.Join(reasons, "，")
}
