// Command diagnose compares offline aggregate windows. It never starts a probe.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/292991029/04-ebpf-observability-probe/internal/diagnosis"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	f.SetOutput(stderr)
	input := f.String("input", "", "读取 JSONL 聚合窗口，用 - 从标准输入读取")
	demo := f.Bool("demo", false, "分析合成的异常与恢复过程")
	normal := f.Bool("demo-normal", false, "分析正常对照组")
	save := f.String("save-windows", "", "将合成窗口写入新的 JSONL 文件")
	html := f.String("html", "", "写入新的离线 HTML 报告")
	jsonOut := f.Bool("json", false, "标准输出使用 JSON 格式")
	if err := f.Parse(args); err != nil {
		return err
	}
	modes := 0
	for _, mode := range []bool{*input != "", *demo, *normal} {
		if mode {
			modes++
		}
	}
	if f.NArg() != 0 || modes != 1 || (*input != "" && *save != "") {
		return errors.New("请选择 --input <文件或 ->、--demo 或 --demo-normal 之一，仅演示可用 --save-windows")
	}
	var data io.Reader = stdin
	var buf bytes.Buffer
	if *demo || *normal {
		if err := diagnosis.Demo(&buf, *normal); err != nil {
			return err
		}
		data = bytes.NewReader(buf.Bytes())
	} else if *input != "-" {
		file, err := os.Open(*input)
		if err != nil {
			return err
		}
		defer file.Close()
		data = file
	}
	r, err := diagnosis.Analyze(data)
	if err != nil {
		return err
	}
	if *save != "" {
		if err := writeNew(*save, buf.Bytes()); err != nil {
			return err
		}
	}
	if *html != "" {
		buf.Reset()
		if err := r.HTML(&buf); err != nil {
			return err
		}
		if err := writeNew(*html, buf.Bytes()); err != nil {
			return err
		}
	}
	if *jsonOut {
		return json.NewEncoder(stdout).Encode(r)
	}
	_, err = io.WriteString(stdout, r.Text())
	return err
}

func writeNew(path string, body []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	return errors.Join(err, file.Close())
}
