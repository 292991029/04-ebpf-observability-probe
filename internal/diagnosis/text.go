package diagnosis

import (
	"fmt"
	"strings"
)

func (r Report) Source() string {
	if r.Synthetic {
		return "合成演示"
	}
	return "导入快照"
}

func (r Report) Status() string {
	switch {
	case r.Ready == 0:
		return "数据不足，尚未建立基线"
	case r.Active > 0:
		return "仍有异常未确认恢复"
	case r.Incidents > 0:
		return "已确认的异常均已恢复"
	case r.Windows <= TrainingWindows:
		return "已建立基线，等待后续窗口"
	default:
		return "未确认持续异常"
	}
}

func (r Report) Text() string {
	var out strings.Builder
	fmt.Fprintf(&out, "%s · %s\n%d 窗 × %d 秒 · %d/%d 个端点已建基线 · %d 次异常 · %d 次未恢复\n", r.Source(), r.Status(), r.Windows, r.WindowSec, r.Ready, len(r.Endpoints), r.Incidents, r.Active)
	for _, s := range r.Endpoints {
		if b := s.Baseline; b != nil {
			fmt.Fprintf(&out, "%s  基线 P99 %.2f ms，错误率 %.2f%%，QPS %.2f，末窗%s\n", s.Route, b.Median.P99Ms, b.Median.ErrorPct, b.Median.QPS, s.Last.State)
		} else {
			fmt.Fprintf(&out, "%s  基线不足 %d/%d 窗\n", s.Route, s.Trained, TrainingWindows)
		}
	}
	for _, e := range r.Events {
		fmt.Fprintf(&out, "%s UTC  %s  %s  %s\n", e.At.Format("2006-01-02 15:04:05"), e.State, e.Route, e.Evidence)
		for _, c := range e.Related {
			fmt.Fprintf(&out, "  同窗变化  %s\n", c)
		}
	}
	for _, n := range r.Quality {
		fmt.Fprintf(&out, "%s UTC  可信度低  %s\n", n.At.Format("2006-01-02 15:04:05"), n.Reason)
	}
	out.WriteString("同窗变化只表明时间相关，无法据此推断因果。缺测和低样本不能证明恢复。\n")
	return out.String()
}
