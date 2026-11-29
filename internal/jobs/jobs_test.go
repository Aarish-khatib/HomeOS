package jobs

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"homeos/internal/store"
)

func TestJobStateMachineAllowsRecoveryAndRejectsShortcuts(t *testing.T) {
	if !CanTransition(Queued, Validating) || !CanTransition(Failed, RollingBack) || !CanTransition(RollingBack, RolledBack) {
		t.Fatal("expected normal execution and rollback transitions to be allowed")
	}
	if CanTransition(Queued, Succeeded) || CanTransition(Succeeded, Running) || CanTransition(Cancelled, Preparing) {
		t.Fatal("state machine allowed an invalid or terminal transition")
	}
}

func TestEngineResumesPersistedQueuedJobsAndMarksActiveJobsAfterRestart(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	queued, _, err := manager.Submit(ctx, "queued-demo", "queued-request", "install", "owner")
	if err != nil {
		t.Fatal(err)
	}
	active, _, err := manager.Submit(ctx, "demo", "active-request", "start", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Transition(ctx, active.ID, Validating, ""); err != nil {
		t.Fatal(err)
	}
	blocked, _, err := manager.Submit(ctx, "demo", "blocked-request", "restart", "owner")
	if err != nil {
		t.Fatal(err)
	}
	executor := &completingExecutor{manager: manager, completed: make(chan string, 1)}
	engine, err := NewEngine(manager, repository, executor, 8)
	if err != nil {
		t.Fatal(err)
	}
	engineCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := engine.Start(engineCtx, 1); err != nil {
		t.Fatal(err)
	}
	select {
	case completedID := <-executor.completed:
		if completedID != queued.ID {
			t.Fatalf("engine executed %q, want queued job %q", completedID, queued.ID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("engine did not resume queued job")
	}
	completed, err := repository.GetJob(ctx, queued.ID)
	if err != nil || completed.State != string(Succeeded) {
		t.Fatalf("resumed job = %#v, err=%v", completed, err)
	}
	interrupted, err := repository.GetJob(ctx, active.ID)
	if err != nil || interrupted.State != string(NeedsReconciliation) {
		t.Fatalf("interrupted job = %#v, err=%v", interrupted, err)
	}
	blockedJob, err := repository.GetJob(ctx, blocked.ID)
	if err != nil || blockedJob.State != string(Queued) {
		t.Fatalf("same-app queued job was not held during reconciliation: %#v, err=%v", blockedJob, err)
	}
}

func TestEngineRecoveryPaginatesPastOneThousandInterruptedJobs(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	const count = 1001
	var lastJob store.Job
	for index := range count {
		job, _, err := manager.Submit(ctx, "bulk-recovery", fmt.Sprintf("interrupted-%04d", index), "start", "owner")
		if err != nil {
			t.Fatalf("submit interrupted job %d: %v", index, err)
		}
		if _, err := manager.Transition(ctx, job.ID, Validating, ""); err != nil {
			t.Fatalf("activate interrupted job %d: %v", index, err)
		}
		lastJob = job
	}
	engine, err := NewEngine(manager, repository, reconciliationRequestedExecutor{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	engineCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := engine.Start(engineCtx, 1); err != nil {
		t.Fatalf("Start() recovery: %v", err)
	}
	cancel()

	updatedLastJob, err := repository.GetJob(ctx, lastJob.ID)
	if err != nil || updatedLastJob.State != string(NeedsReconciliation) {
		t.Fatalf("last interrupted job = %#v, err=%v; want reconciliation hold beyond first batch", updatedLastJob, err)
	}
	remaining, err := repository.ListInterruptedJobs(ctx, 1)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("remaining interrupted jobs = %#v, err=%v", remaining, err)
	}
}

func TestEngineStartupCanRetryAfterRecoveryQueryFailure(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	flakyRepository := &interruptedQueryFailureRepository{Store: repository, failuresRemaining: 1}
	engine, err := NewEngine(manager, flakyRepository, reconciliationRequestedExecutor{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(ctx, 1); err == nil {
		t.Fatal("Start() succeeded after the recovery query failed")
	}
	engineCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := engine.Start(engineCtx, 1); err != nil {
		t.Fatalf("Start() did not recover after the transient database error: %v", err)
	}
	cancel()
}

type interruptedQueryFailureRepository struct {
	*store.Store
	failuresRemaining int
}

func (r *interruptedQueryFailureRepository) ListInterruptedJobs(ctx context.Context, limit int) ([]store.Job, error) {
	if r.failuresRemaining > 0 {
		r.failuresRemaining--
		return nil, errors.New("simulated database query failure")
	}
	return r.Store.ListInterruptedJobs(ctx, limit)
}

type completingExecutor struct {
	manager   *Manager
	completed chan string
}

func (e *completingExecutor) Execute(ctx context.Context, job store.Job) error {
	for _, next := range []State{Preparing, Running, Succeeded} {
		if _, err := e.manager.Transition(ctx, job.ID, next, ""); err != nil {
			return err
		}
	}
	e.completed <- job.ID
	return nil
}

func TestSubmitIsIdempotentAndTransitionsPersist(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	first, created, err := manager.Submit(ctx, "demo", "request-1", "install", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	if !created || first.State != string(Queued) {
		t.Fatalf("first Submit() = %#v, created=%v", first, created)
	}
	replay, created, err := manager.Submit(ctx, "demo", "request-1", "install", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	if created || replay.ID != first.ID {
		t.Fatalf("replayed Submit() = %#v, created=%v; want original job", replay, created)
	}
	if _, err := manager.Transition(ctx, first.ID, Running, ""); err == nil {
		t.Fatal("Transition() allowed queued -> running shortcut")
	}
	for _, next := range []State{Validating, Preparing, Running, HealthChecking, Succeeded} {
		if _, err := manager.Transition(ctx, first.ID, next, ""); err != nil {
			t.Fatalf("Transition(%s) error = %v", next, err)
		}
	}
	persisted, err := repository.GetJob(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.State != string(Succeeded) {
		t.Fatalf("persisted state = %q, want succeeded", persisted.State)
	}
	if _, _, err := manager.Submit(ctx, "other-app", "request-1", "install", "owner-1"); err == nil {
		t.Fatal("Submit() reused idempotency key for a different job")
	}
}

func TestEngineDoesNotFailOrReleaseJobWhenExecutorRequestsReconciliation(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	job, _, err := manager.Submit(ctx, "demo", "hold-request", "start", "owner")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewEngine(manager, repository, reconciliationRequestedExecutor{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	engine.executeOne(ctx, job.ID)
	updated, err := repository.GetJob(ctx, job.ID)
	if err != nil || updated.State != string(Validating) {
		t.Fatalf("held job = %#v, err=%v; it must not be marked failed", updated, err)
	}
	queued, err := repository.ListQueuedJobs(ctx, 10)
	if err != nil || len(queued) != 0 {
		t.Fatalf("queued work was released while job remained unresolved: %#v, err=%v", queued, err)
	}
}

type reconciliationRequestedExecutor struct{}

func (reconciliationRequestedExecutor) Execute(context.Context, store.Job) error {
	return ErrNeedsReconciliation
}

func TestEngineSerializesOperationsForTheSameApp(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := manager.Submit(ctx, "demo", "serial-request-1", "install", "owner")
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := manager.Submit(ctx, "demo", "serial-request-2", "install", "owner")
	if err != nil {
		t.Fatal(err)
	}
	executor := &serialCheckingExecutor{manager: manager, completed: make(chan struct{}, 2)}
	engine, err := NewEngine(manager, repository, executor, 8)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(ctx, 2); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-executor.completed:
		case <-time.After(3 * time.Second):
			t.Fatal("engine did not complete both queued operations")
		}
	}
	if got := executor.maxActive.Load(); got != 1 {
		t.Fatalf("maximum concurrent operations for one app = %d, want 1", got)
	}
	for _, jobID := range []string{first.ID, second.ID} {
		job, err := repository.GetJob(ctx, jobID)
		if err != nil || job.State != string(Succeeded) {
			t.Fatalf("job %q = %#v, err=%v", jobID, job, err)
		}
	}
}

type serialCheckingExecutor struct {
	manager   *Manager
	active    atomic.Int32
	maxActive atomic.Int32
	completed chan struct{}
}

func (e *serialCheckingExecutor) Execute(ctx context.Context, job store.Job) error {
	active := e.active.Add(1)
	defer e.active.Add(-1)
	for previous := e.maxActive.Load(); active > previous; previous = e.maxActive.Load() {
		if e.maxActive.CompareAndSwap(previous, active) {
			break
		}
	}
	time.Sleep(25 * time.Millisecond)
	for _, next := range []State{Preparing, Running, HealthChecking, Succeeded} {
		if _, err := e.manager.Transition(ctx, job.ID, next, ""); err != nil {
			return err
		}
	}
	e.completed <- struct{}{}
	return nil
}
