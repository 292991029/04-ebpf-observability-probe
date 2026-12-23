package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestDemoFileAndPipe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "windows.jsonl")
	html := filepath.Join(dir, "report.html")
	var demo, replay, pipe bytes.Buffer
	if err := run([]string{"--demo", "--save-windows", path, "--html", html, "--json"}, nil, &demo, io.Discard); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(html); err != nil || !bytes.Contains(b, []byte("确认恢复")) {
		t.Fatalf("bad HTML %v", err)
	}
	if err := run([]string{"--input", path, "--json"}, nil, &replay, io.Discard); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--input", "-", "--json"}, bytes.NewReader(b), &pipe, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(demo.Bytes()) || !bytes.Equal(demo.Bytes(), replay.Bytes()) || !bytes.Equal(demo.Bytes(), pipe.Bytes()) {
		t.Fatal("non-repeatable replay")
	}
	if err := run([]string{"--input", path, "--html", path}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("overwrote input")
	}
}

func TestModeSelection(t *testing.T) {
	for _, args := range [][]string{nil, {"--demo", "--input", "-"}, {"--demo-normal", "--demo"}, {"--input", "-", "--save-windows", "sample.jsonl"}} {
		if err := run(args, nil, io.Discard, io.Discard); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
