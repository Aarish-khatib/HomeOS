package jobs

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"homeos/internal/store"
)

type InstallPlanWorker interface {
	Execute(context.Context, string) error
	ReconcileRollback(context.Context, string) error
}

type InstallPlanQueueStore interface {
	GetInstallPlan(context.Context, string) (store.InstallPlan, error)
	ListQueuedInstallPlans(context.Context, int) ([]store.InstallPlan, error)
	ListReconciliationInstallPlans(context.Context, int) ([]store.InstallPlan, error)
}

type installPlanTask struct {
	planID    string
	reconcile bool
}

type InstallPlanEngine struct {
	repo    InstallPlanQueueStore
	worker  InstallPlanWorker
	queue   chan installPlanTask
	mu      sync.Mutex
	queued  map[string]struct{}
	started bool
}

func NewInstallPlanEngine(repo InstallPlanQueueStore, worker InstallPlanWorker, capacity int) (*InstallPlanEngine, error) {
	if repo == nil || worker == nil {
		return nil, errors.New("install plan store and worker are required")
	}
	if capacity < 1 || capacity > 10000 {
		return nil, errors.New("install plan queue capacity must be between 1 and 10000")
	}
	return &InstallPlanEngine{repo: repo, worker: worker, queue: make(chan installPlanTask, capacity), queued: make(map[string]struct{})}, nil
}

func (e *InstallPlanEngine) Start(ctx context.Context, workers int) error {
	if workers < 1 || workers > 8 {
		return errors.New("install plan worker count must be between 1 and 8")
	}
	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		return errors.New("install plan engine is already started")
	}
	e.started = true
	e.mu.Unlock()
	for range workers {
		go e.run(ctx)
	}
	go e.requeue(ctx)
	return nil
}

func (e *InstallPlanEngine) Submit(ctx context.Context, planID string) error {
	if planID == "" {
		return errors.New("install plan ID is required")
	}
	if !e.isStarted() {
		return errors.New("install plan engine is not started")
	}
	plan, err := e.repo.GetInstallPlan(ctx, planID)
	if err != nil {
		return fmt.Errorf("load install plan before queueing: %w", err)
	}
	if plan.State != "queued" {
		return fmt.Errorf("install plan %q is not queued", planID)
	}
	return e.enqueue(ctx, installPlanTask{planID: planID})
}

func (e *InstallPlanEngine) SubmitReconciliation(ctx context.Context, planID string) error {
	if planID == "" {
		return errors.New("install plan ID is required")
	}
	if !e.isStarted() {
		return errors.New("install plan engine is not started")
	}
	plan, err := e.repo.GetInstallPlan(ctx, planID)
	if err != nil {
		return fmt.Errorf("load install plan before reconciliation queueing: %w", err)
	}
	if plan.State != "rolling-back" {
		return fmt.Errorf("install plan %q is not queued for reconciliation", planID)
	}
	return e.enqueue(ctx, installPlanTask{planID: planID, reconcile: true})
}

func (e *InstallPlanEngine) isStarted() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.started
}

func (e *InstallPlanEngine) enqueue(ctx context.Context, task installPlanTask) error {
	e.mu.Lock()
	if _, exists := e.queued[task.planID]; exists {
		e.mu.Unlock()
		return nil
	}
	e.queued[task.planID] = struct{}{}
	e.mu.Unlock()
	select {
	case e.queue <- task:
		return nil
	case <-ctx.Done():
		e.forget(task.planID)
		return ctx.Err()
	default:
		e.forget(task.planID)
		return errors.New("install plan queue is full")
	}
}

func (e *InstallPlanEngine) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case task := <-e.queue:
			if task.reconcile {
				_ = e.worker.ReconcileRollback(ctx, task.planID)
			} else {
				_ = e.worker.Execute(ctx, task.planID)
			}
			e.forget(task.planID)
		}
	}
}

func (e *InstallPlanEngine) requeue(ctx context.Context) {
	for {
		plans, err := e.repo.ListQueuedInstallPlans(ctx, 100)
		if err == nil {
			for _, plan := range plans {
				if err := e.enqueue(ctx, installPlanTask{planID: plan.ID}); err != nil {
					break
				}
			}
		}
		plans, err = e.repo.ListReconciliationInstallPlans(ctx, 100)
		if err == nil {
			for _, plan := range plans {
				if err := e.enqueue(ctx, installPlanTask{planID: plan.ID, reconcile: true}); err != nil {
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

func (e *InstallPlanEngine) forget(planID string) {
	e.mu.Lock()
	delete(e.queued, planID)
	e.mu.Unlock()
}
