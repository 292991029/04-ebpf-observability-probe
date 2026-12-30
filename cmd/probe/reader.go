package main

import (
	"context"
	"errors"

	"github.com/292991029/04-ebpf-observability-probe/internal/ebpf"
)

// The reader is the sole producer. Its exit must also wake the UI, stats
// ticker and HTTP server, even when no signal has been received.
func startReader(ctx context.Context, stop context.CancelFunc, run func(context.Context, chan<- ebpf.Event) error, events chan<- ebpf.Event) <-chan error {
	done := make(chan error, 1)
	go func() {
		err := run(ctx, events)
		if err == nil && ctx.Err() == nil {
			err = errors.New("event reader exited unexpectedly")
		}
		stop()
		close(events)
		done <- err
	}()
	return done
}
