package main

import (
	"context"
	"log/slog"
	"time"
)

const workerLeaseSweepInterval = 15 * time.Second

type workerLeaseReconciler interface {
	ReconcileExpiredWorkerJobs(context.Context, time.Time) error
}

func runWorkerLeaseSweeper(ctx context.Context, logger *slog.Logger, reconciler workerLeaseReconciler) {
	runWorkerLeaseSweeperAtInterval(ctx, logger, reconciler, workerLeaseSweepInterval)
}

func runWorkerLeaseSweeperAtInterval(ctx context.Context, logger *slog.Logger, reconciler workerLeaseReconciler, interval time.Duration) {
	if logger == nil {
		logger = slog.Default()
	}
	if interval <= 0 {
		interval = workerLeaseSweepInterval
	}
	sweep := func() {
		if err := reconciler.ReconcileExpiredWorkerJobs(ctx, time.Now().UTC()); err != nil && ctx.Err() == nil {
			logger.Warn("expired worker job reconciliation failed", "error", err)
		}
	}
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}
