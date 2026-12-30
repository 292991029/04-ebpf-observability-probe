package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
)

func TestReaderFailureCancelsWithoutWaitingForSignal(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	failure := errors.New("simulated read failure")
	events := make(chan ebpf.Event, 1)
	done := startReader(ctx, stop, func(_ context.Context, out chan<- ebpf.Event) error {
		out <- ebpf.Event{TsNs: 42}
		return failure
	}, events)
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("reader failure did not stop the service")
	}
	if err := <-done; !errors.Is(err, failure) {
		t.Fatalf("lost reader error: %v", err)
	}
	if ev := <-events; ev.TsNs != 42 {
		t.Fatal("lost buffered event")
	}
	if _, open := <-events; open {
		t.Fatal("event channel left open")
	}
}

func TestReaderNormalAndUnexpectedClosure(t *testing.T) {
	for _, requested := range []bool{false, true} {
		ctx, stop := context.WithCancel(context.Background())
		if requested {
			stop()
		}
		done := startReader(ctx, stop, func(context.Context, chan<- ebpf.Event) error {
			return nil
		}, make(chan ebpf.Event))
		err := <-done
		stop()
		if (err == nil) != requested {
			t.Fatalf("requested shutdown %v: got %v", requested, err)
		}
	}
}
