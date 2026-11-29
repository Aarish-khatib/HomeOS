package jobs

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"homeos/internal/store"
)

type Executor interface {
	Execute(context.Context, store.Job) error
}

type Engine struct {
	manager *Manager
	repo    interface {
		GetJob(context.Context, string) (store.Job, error)
		ListQueuedJobs(context.Context, int) ([]store.Job, error)
		ListInterruptedJobs(context.Context, int) ([]store.Job, error)
	}
	executor Executor
	queue    chan string
	mu       sync.Mutex
	queued   map[string]struct{}
	appLocks map[string]*appExecutionLock
	started  bool
}

type appExecutionLock struct {
	mu   sync.Mutex
	refs int
}

func NewEngine(manager *Manager, repo interface {
	GetJob(context.Context, string) (store.Job, error)
	ListQueuedJobs(context.Context, int) ([]store.Job, error)
	ListInterruptedJobs(context.Context, int) ([]store.Job, error)
}, executor Executor, capacity int) (*Engine, error) {
	if manager == nil || repo == nil || executor == nil {
		return nil, errors.New("job manager, repository, and executor are required")
	}
	if capacity < 1 || capacity > 10000 {
		return nil, errors.New("job queue capacity must be between 1 and 10000")
	}
	return &Engine{manager: manager, repo: repo, executor: executor, queue: make(chan string, capacity),
		queued: make(map[string]struct{}), appLocks: make(map[string]*appExecutionLock)}, nil
}

func (e *Engine) Start(ctx context.Context, workers int) error {
	if workers < 1 || workers > 32 {
		return errors.New("job worker count must be between 1 and 32")
	}
	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		return errors.New("job engine is already started")
	}
	e.started = true
	e.mu.Unlock()
	if err := e.recoverInterruptedJobs(ctx); err != nil {
		e.mu.Lock()
		e.started = false
		e.mu.Unlock()
		return fmt.Errorf("recover interrupted lifecycle jobs before starting workers: %w", err)
	}
	for range workers {
		go e.worker(ctx)
	}
	go e.requeueLoop(ctx)
	return nil
}

func (e *Engine) recoverInterruptedJobs(ctx context.Context) error {
	for {
		interrupted, err := e.repo.ListInterruptedJobs(ctx, 1000)
		if err != nil {
			return err
		}
		if len(interrupted) == 0 {
			return nil
		}
		for _, job := range interrupted {
			if _, err := e.manager.Transition(ctx, job.ID, NeedsReconciliation, "service restarted while the lifecycle job was active"); err != nil {
				return fmt.Errorf("mark interrupted job %s for reconciliation: %w", job.ID, err)
			}
		}
	}
}

func (e *Engine) requeueLoop(ctx context.Context) {
	for {
		jobs, err := e.repo.ListQueuedJobs(ctx, 100)
		if err == nil {
			for _, job := range jobs {
				if err := e.Enqueue(ctx, job.ID); err != nil {
					break
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (e *Engine) Submit(ctx context.Context, appID, requestKey, operation, actor string) (store.Job, bool, error) {
	job, created, err := e.manager.Submit(ctx, appID, requestKey, operation, actor)
	if err != nil {
		return store.Job{}, false, err
	}
	if job.State == string(Queued) {
		if err := e.Enqueue(ctx, job.ID); err != nil {
			return job, created, err
		}
	}
	return job, created, nil
}

func (e *Engine) Enqueue(ctx context.Context, jobID string) error {
	job, err := e.repo.GetJob(ctx, jobID)
	if err != nil {
		return fmt.Errorf("load lifecycle job for queue: %w", err)
	}
	if job.State != string(Queued) {
		return fmt.Errorf("job %q is not queued", jobID)
	}
	e.mu.Lock()
	if _, exists := e.queued[jobID]; exists {
		e.mu.Unlock()
		return nil
	}
	e.queued[jobID] = struct{}{}
	e.mu.Unlock()
	select {
	case e.queue <- jobID:
		return nil
	case <-ctx.Done():
		e.mu.Lock()
		delete(e.queued, jobID)
		e.mu.Unlock()
		return ctx.Err()
	default:
		e.mu.Lock()
		delete(e.queued, jobID)
		e.mu.Unlock()
		return errors.New("lifecycle job queue is full")
	}
}

func (e *Engine) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case jobID := <-e.queue:
			e.executeOne(ctx, jobID)
		}
	}
}

func (e *Engine) executeOne(ctx context.Context, jobID string) {
	defer func() {
		e.mu.Lock()
		delete(e.queued, jobID)
		e.mu.Unlock()
	}()
	job, err := e.repo.GetJob(ctx, jobID)
	if err != nil || job.State != string(Queued) {
		return
	}
	releaseAppLock := e.acquireAppLock(job.AppID)
	defer releaseAppLock()
	job, err = e.repo.GetJob(ctx, jobID)
	if err != nil || job.State != string(Queued) {
		return
	}
	job, err = e.manager.Transition(ctx, job.ID, Validating, "")
	if err != nil {
		return
	}
	if err := e.executor.Execute(ctx, job); err != nil && !errors.Is(err, ErrNeedsReconciliation) {
		current, getErr := e.repo.GetJob(ctx, job.ID)
		if getErr == nil && CanTransition(State(current.State), Failed) {
			_, _ = e.manager.Transition(ctx, job.ID, Failed, "lifecycle operation failed")
		}
	}
}

func (e *Engine) acquireAppLock(appID string) func() {
	e.mu.Lock()
	lock := e.appLocks[appID]
	if lock == nil {
		lock = &appExecutionLock{}
		e.appLocks[appID] = lock
	}
	lock.refs++
	e.mu.Unlock()

	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		e.mu.Lock()
		lock.refs--
		if lock.refs == 0 && e.appLocks[appID] == lock {
			delete(e.appLocks, appID)
		}
		e.mu.Unlock()
	}
}
