package jobs

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestLifecycleExecutorInstallsAndVerifiesEveryService(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	appManifest := lifecycleManifest(t)
	if _, err := repository.Install(ctx, appManifest); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	job, _, err := manager.Submit(ctx, appManifest.AppID, "install-request", "install", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	job, err = manager.Transition(ctx, job.ID, Validating, "")
	if err != nil {
		t.Fatal(err)
	}
	host := &lifecycleHost{status: []byte(`[{"Service":"web","State":"running"}]`)}
	executor := LifecycleExecutor{Manager: manager, Store: repository, Host: host}
	if err := executor.Execute(ctx, job); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	app, err := repository.GetApp(ctx, appManifest.AppID)
	if err != nil {
		t.Fatal(err)
	}
	if app.State != "running" {
		t.Fatalf("app state = %q, want running", app.State)
	}
	completed, err := repository.GetJob(ctx, job.ID)
	if err != nil || completed.State != string(Succeeded) {
		t.Fatalf("job = %#v, err=%v", completed, err)
	}
	if len(host.operations) != 2 || host.operations[0] != hostrpc.InstallApp || host.operations[1] != hostrpc.ReadAppStatus {
		t.Fatalf("host operations = %#v", host.operations)
	}
	audit, err := repository.ListAudit(ctx, 10)
	if err != nil || len(audit) != 1 || audit[0].Result != "success" || audit[0].Target != appManifest.AppID {
		t.Fatalf("audit records = %#v, err=%v", audit, err)
	}
}

func TestLifecycleExecutorFailsClosedOnNonRunningService(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	appManifest := lifecycleManifest(t)
	if _, err := repository.Install(ctx, appManifest); err != nil {
		t.Fatal(err)
	}
	manager, _ := NewManager(repository)
	job, _, err := manager.Submit(ctx, appManifest.AppID, "bad-install", "install", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	job, _ = manager.Transition(ctx, job.ID, Validating, "")
	host := &lifecycleHost{status: []byte(`[{"Service":"web","State":"exited"}]`)}
	executor := LifecycleExecutor{Manager: manager, Store: repository, Host: host}
	if err := executor.Execute(ctx, job); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("Execute() error = %v, want status failure", err)
	}
	app, err := repository.GetApp(ctx, appManifest.AppID)
	if err != nil || app.State != "staged" {
		t.Fatalf("app = %#v, err=%v; want safely retryable staged state after cleanup", app, err)
	}
	if len(host.operations) != 3 || host.operations[2] != hostrpc.CleanupApp {
		t.Fatalf("failed install cleanup operations = %#v, want install, status, remove-cleanup", host.operations)
	}
}

func TestLifecycleExecutorWaitsForDeclaredHealthChecks(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	appManifest := lifecycleManifest(t)
	appManifest.Services[0].HealthCheck = &manifest.HealthCheck{Command: []string{"/app/health"}, IntervalSec: 1, TimeoutSec: 1, Retries: 2, StartPeriodSec: 0}
	if _, err := repository.Install(ctx, appManifest); err != nil {
		t.Fatal(err)
	}
	manager, _ := NewManager(repository)
	job, _, err := manager.Submit(ctx, appManifest.AppID, "health-check-install", "install", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	job, _ = manager.Transition(ctx, job.ID, Validating, "")
	host := &lifecycleHost{statuses: [][]byte{
		[]byte(`[{"Service":"web","State":"running","Health":"starting"}]`),
		[]byte(`[{"Service":"web","State":"running","Health":"healthy"}]`),
	}}
	executor := LifecycleExecutor{Manager: manager, Store: repository, Host: host, HealthPollInterval: time.Millisecond}
	if err := executor.Execute(ctx, job); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if host.statusReads != 2 {
		t.Fatalf("status reads = %d, want wait for second healthy result", host.statusReads)
	}
}

func TestLifecycleExecutorKeepsFailedStateWhenInstallCleanupFails(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	appManifest := lifecycleManifest(t)
	if _, err := repository.Install(ctx, appManifest); err != nil {
		t.Fatal(err)
	}
	manager, _ := NewManager(repository)
	job, _, err := manager.Submit(ctx, appManifest.AppID, "cleanup-fails", "install", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	job, _ = manager.Transition(ctx, job.ID, Validating, "")
	host := &lifecycleHost{status: []byte(`[]`), failRemove: true}
	executor := LifecycleExecutor{Manager: manager, Store: repository, Host: host}
	if err := executor.Execute(ctx, job); err == nil {
		t.Fatal("Execute() succeeded after failed install cleanup")
	}
	app, err := repository.GetApp(ctx, appManifest.AppID)
	if err != nil || app.State != "failed" {
		t.Fatalf("app = %#v, err=%v; want operator-reconciliation state", app, err)
	}
	interrupted, err := repository.GetJob(ctx, job.ID)
	if err != nil || interrupted.State != string(NeedsReconciliation) || interrupted.PriorAppState != "staged" {
		t.Fatalf("failed install was not held with its original state: %#v, err=%v", interrupted, err)
	}
	queued, err := repository.ListJobsNeedingReconciliation(ctx, 10)
	if err != nil || len(queued) != 1 || queued[0].ID != job.ID {
		t.Fatalf("reconciliation queue = %#v, err=%v", queued, err)
	}
	audit, err := repository.ListAudit(ctx, 10)
	if err != nil || len(audit) != 1 || audit[0].Result != "failure" || audit[0].Action != "app.install" {
		t.Fatalf("failure audit = %#v, err=%v", audit, err)
	}
}

func TestLifecycleExecutorBlocksSourceRemovalWhileConsumerUsesSharedVolume(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	source := lifecycleManifest(t)
	source.Services[0].Storage = []manifest.StorageMount{{Name: "library", ContainerPath: "/data"}}
	source.VolumeExports = []manifest.VolumeExport{{Name: "movies", Volume: "library", Subpath: "Movies"}}
	if _, err := repository.Install(ctx, source); err != nil {
		t.Fatal(err)
	}
	consumer := lifecycleManifest(t)
	consumer.AppID = "media-server"
	consumer.Dependencies = []string{source.AppID}
	consumer.Services[0].SharedStorage = []manifest.SharedStorageMount{{Name: "movies", ContainerPath: "/data/movies", SourceApp: source.AppID,
		SourceExport: "movies", SourceVolume: "library", SourceSubpath: "Movies"}}
	if _, err := repository.Install(ctx, consumer); err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAppState(ctx, source.AppID, "stopped", "test setup"); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	job, _, err := manager.Submit(ctx, source.AppID, "remove-with-consumer", "remove", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	job, err = manager.Transition(ctx, job.ID, Validating, "")
	if err != nil {
		t.Fatal(err)
	}
	host := &lifecycleHost{}
	executor := LifecycleExecutor{Manager: manager, Store: repository, Host: host}
	if err := executor.Execute(ctx, job); err == nil || !strings.Contains(err.Error(), "uses its managed storage") {
		t.Fatalf("Execute() error = %v, want shared-volume removal refusal", err)
	}
	if len(host.operations) != 0 {
		t.Fatalf("source removal reached host before consumer guard: %#v", host.operations)
	}
	current, err := repository.GetJob(ctx, job.ID)
	if err != nil || current.State != string(Validating) {
		t.Fatalf("refused removal unexpectedly prepared runtime job: %#v, %v", current, err)
	}
	if _, err := repository.PrepareLifecycleJob(ctx, job.ID, source.AppID); err == nil || !strings.Contains(err.Error(), "invalidate managed storage") {
		t.Fatalf("transactional lifecycle preparation error = %v, want shared-volume guard", err)
	}
}

func TestPartialRuntimeFailuresEnterReconciliationHold(t *testing.T) {
	tests := []struct {
		operation string
		prior     string
		runtimeOp hostrpc.Operation
	}{
		{"start", "stopped", hostrpc.StartApp},
		{"restart", "running", hostrpc.RestartApp},
		{"stop", "running", hostrpc.StopApp},
		{"remove", "running", hostrpc.RemoveApp},
	}
	for _, test := range tests {
		t.Run(test.operation, func(t *testing.T) {
			ctx := context.Background()
			repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer repository.Close()
			appManifest := lifecycleManifest(t)
			app, err := repository.Install(ctx, appManifest)
			if err != nil {
				t.Fatal(err)
			}
			if err := repository.SetAppState(ctx, app.ID, test.prior, "test starting state"); err != nil {
				t.Fatal(err)
			}
			manager, _ := NewManager(repository)
			job, _, err := manager.Submit(ctx, app.ID, "failure-"+test.operation, test.operation, "owner-1")
			if err != nil {
				t.Fatal(err)
			}
			job, err = manager.Transition(ctx, job.ID, Validating, "")
			if err != nil {
				t.Fatal(err)
			}
			host := &lifecycleHost{failOperation: test.runtimeOp}
			executor := LifecycleExecutor{Manager: manager, Store: repository, Host: host}
			if err := executor.Execute(ctx, job); !errors.Is(err, ErrNeedsReconciliation) {
				t.Fatalf("Execute() error = %v, want reconciliation hold", err)
			}
			updatedJob, err := repository.GetJob(ctx, job.ID)
			if err != nil || updatedJob.State != string(NeedsReconciliation) || updatedJob.PriorAppState != test.prior {
				t.Fatalf("job = %#v, err=%v; want held with execution-time prior state", updatedJob, err)
			}
			updatedApp, err := repository.GetApp(ctx, app.ID)
			if err != nil || updatedApp.State != "failed" {
				t.Fatalf("app = %#v, err=%v; want held failed marker", updatedApp, err)
			}
			queued, err := repository.ListQueuedJobs(ctx, 10)
			if err != nil || len(queued) != 0 {
				t.Fatalf("queued work escaped reconciliation hold: %#v, err=%v", queued, err)
			}
			audit, err := repository.ListAudit(ctx, 10)
			if err != nil || len(audit) != 1 || audit[0].Action != "app."+test.operation || audit[0].Result != "failure" {
				t.Fatalf("failure audit = %#v, err=%v", audit, err)
			}
		})
	}
}

func TestLifecyclePersistenceFailuresEnterReconciliationHold(t *testing.T) {
	tests := []struct {
		name          string
		failStateSave bool
		failAudit     bool
	}{
		{name: "app state write", failStateSave: true},
		{name: "completion audit write", failAudit: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer repository.Close()
			appManifest := lifecycleManifest(t)
			if _, err := repository.Install(ctx, appManifest); err != nil {
				t.Fatal(err)
			}
			manager, err := NewManager(repository)
			if err != nil {
				t.Fatal(err)
			}
			job, _, err := manager.Submit(ctx, appManifest.AppID, "persistence-failure", "install", "owner-1")
			if err != nil {
				t.Fatal(err)
			}
			job, err = manager.Transition(ctx, job.ID, Validating, "")
			if err != nil {
				t.Fatal(err)
			}
			host := &lifecycleHost{status: []byte(`[ {"Service":"web","State":"running"} ]`)}
			failingStore := &lifecyclePersistenceFailureStore{
				LifecycleStore: repository,
				failStateSave:  test.failStateSave,
				failAudit:      test.failAudit,
			}
			executor := LifecycleExecutor{Manager: manager, Store: failingStore, Host: host}
			if err := executor.Execute(ctx, job); !errors.Is(err, ErrNeedsReconciliation) {
				t.Fatalf("Execute() error = %v, want reconciliation hold", err)
			}
			updatedApp, err := repository.GetApp(ctx, appManifest.AppID)
			if err != nil || updatedApp.State != "failed" {
				t.Fatalf("app = %#v, err=%v; want held failed marker", updatedApp, err)
			}
			updatedJob, err := repository.GetJob(ctx, job.ID)
			if err != nil || updatedJob.State != string(NeedsReconciliation) {
				t.Fatalf("job = %#v, err=%v; want reconciliation hold", updatedJob, err)
			}
			audit, err := repository.ListAudit(ctx, 10)
			if err != nil || len(audit) != 1 || audit[0].Result != "failure" {
				t.Fatalf("failure audit = %#v, err=%v", audit, err)
			}
		})
	}
}

type lifecyclePersistenceFailureStore struct {
	LifecycleStore
	failStateSave bool
	failAudit     bool
}

func (s *lifecyclePersistenceFailureStore) SetAppState(ctx context.Context, appID, state, message string) error {
	if s.failStateSave {
		return errors.New("simulated app state write failure")
	}
	return s.LifecycleStore.SetAppState(ctx, appID, state, message)
}

func (s *lifecyclePersistenceFailureStore) RecordAudit(ctx context.Context, event store.AuditEvent) (store.AuditEvent, error) {
	if s.failAudit {
		return store.AuditEvent{}, errors.New("simulated lifecycle audit write failure")
	}
	return s.LifecycleStore.RecordAudit(ctx, event)
}

type lifecycleHost struct {
	operations    []hostrpc.Operation
	status        []byte
	statuses      [][]byte
	statusReads   int
	failRemove    bool
	failOperation hostrpc.Operation
}

func (h *lifecycleHost) Call(_ context.Context, operation hostrpc.Operation, _ *manifest.Manifest, _ string) (hostrpc.Response, error) {
	h.operations = append(h.operations, operation)
	if (operation == hostrpc.CleanupApp && h.failRemove) || operation == h.failOperation {
		return hostrpc.Response{}, errors.New("simulated cleanup failure")
	}
	if operation == hostrpc.ReadAppStatus {
		h.statusReads++
		if len(h.statuses) > 0 {
			index := h.statusReads - 1
			if index >= len(h.statuses) {
				index = len(h.statuses) - 1
			}
			return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true, Output: h.statuses[index]}, nil
		}
		return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true, Output: h.status}, nil
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true}, nil
}

func lifecycleManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	raw := `{"schemaVersion":1,"appId":"demo","publisher":"test","source":"https://github.com/example/demo","version":"1.2.3","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:` + strings.Repeat("a", 64) + `","resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1}}],"resources":{"idleMemoryMiB":64,"expectedMemoryMiB":128,"maxMemoryMiB":512,"expectedDiskMiB":64,"maxDiskMiB":1024,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`
	parsed, err := manifest.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("parse lifecycle fixture: %v", err)
	}
	return parsed
}
