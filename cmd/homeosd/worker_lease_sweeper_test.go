package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkerLeaseSweeperRetriesAndStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reconciler := &fakeWorkerLeaseReconciler{calls: make(chan struct{}, 8)}
	reconciler.failures.Store(1)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	done := make(chan struct{})
	go func() {
		defer close(done)
		runWorkerLeaseSweeperAtInterval(ctx, logger, reconciler, 10*time.Millisecond)
	}()
	for call := 1; call <= 2; call++ {
		select {
		case <-reconciler.calls:
		case <-time.After(time.Second):
			t.Fatalf("sweeper did not make call %d", call)
		}
	}
	if got := reconciler.count.Load(); got < 2 {
		t.Fatalf("sweeper calls = %d, want at least two after retry", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sweeper did not stop after context cancellation")
	}
	callsAtStop := reconciler.count.Load()
	time.Sleep(25 * time.Millisecond)
	if got := reconciler.count.Load(); got != callsAtStop {
		t.Fatalf("sweeper made calls after stopping: before=%d after=%d", callsAtStop, got)
	}
}

type fakeWorkerLeaseReconciler struct {
	calls    chan struct{}
	count    atomic.Int32
	failures atomic.Int32
}

func (r *fakeWorkerLeaseReconciler) ReconcileExpiredWorkerJobs(ctx context.Context, _ time.Time) error {
	r.count.Add(1)
	r.calls <- struct{}{}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if r.failures.Add(-1) >= 0 {
		return errors.New("temporary database error")
	}
	return nil
}
