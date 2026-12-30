// Command seriesbench drives the in-process aggregator with a deterministic,
// virtual-time workload. It does not start a probe or contact a service.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"os"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/aggregator"
)

//go:embed matrix.gohtml
var page string

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, out, stderr io.Writer) error {
	f := flag.NewFlagSet("seriesbench", flag.ContinueOnError)
	f.SetOutput(stderr)
	windows := f.Int("windows", 1, "每阶段完整虚拟窗口数，1–1000")
	rounds := f.Int("rounds", 1, "每组连续运行轮次，1–100")
	limit := f.Int("limit", aggregator.MaxEndpointKeys, "端点明细上限，1–4096")
	file := f.String("json", "", "将所有阶段数据写入新的 JSON 文件")
	html := f.String("html", "", "将离线对比表写入新的 HTML 文件")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *windows < 1 || *windows > 1000 || *rounds < 1 || *rounds > 100 || *limit < 1 || *limit > 4096 {
		return errors.New("参数超出范围，使用 --help 查看选项")
	}
	if *file != "" && *file == *html {
		return errors.New("JSON 和 HTML 请使用不同的文件名")
	}
	m, err := runMatrix(*limit, *windows, *rounds)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "端点  窗口秒  虚拟秒     请求数     折叠数  缺口  采样堆峰值MiB   请求/实秒   恢复轮数")
	for _, c := range m.Cases {
		fmt.Fprintf(out, "%4d %7d %7d %10d %10d %5d %14.2f %12.0f %7d/%d\n", c.Endpoints, c.WindowSec, c.VirtualSeconds, c.Requests, c.Folded, c.Gap, mib(c.SampledPeakBytes), c.RequestsPerSec, c.RecoveredRounds, m.Rounds)
	}
	fmt.Fprintf(out, "矩阵墙钟耗时 %.3f 秒，吞吐按 Record、Expire、Snapshot 计时。折叠请求已计入总量。\n", seconds(m.ElapsedNS))
	if *file != "" {
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		if err := writeNew(*file, append(raw, '\n')); err != nil {
			return err
		}
	}
	if *html != "" {
		var buf bytes.Buffer
		if err := m.render(&buf); err != nil {
			return err
		}
		if err := writeNew(*html, buf.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

func writeNew(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	return errors.Join(err, file.Close())
}

func mib(n uint64) float64    { return float64(n) / (1024 * 1024) }
func seconds(n int64) float64 { return time.Duration(n).Seconds() }

func (c scenario) LastRound() []stage {
	return c.Stages[len(c.Stages)-len(phases):]
}

func (m matrix) render(w io.Writer) error {
	t, err := template.New("matrix").Funcs(template.FuncMap{
		"mib":  func(n uint64) string { return fmt.Sprintf("%.2f", mib(n)) },
		"secs": func(n int64) string { return fmt.Sprintf("%.3f", seconds(n)) },
	}).Parse(page)
	if err != nil {
		return err
	}
	return t.Execute(w, m)
}
