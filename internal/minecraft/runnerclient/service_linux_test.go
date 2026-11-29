package runnerclient

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestServiceHeartbeatsAndHonorsServerNoJobDelay(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	control.claim = func() (RemoteJob, time.Duration, bool, error) {
		return RemoteJob{}, 5 * time.Second, false, nil
	}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, serviceTestExecutorFunc(func(context.Context, RemoteJob) (RemoteJobResult, error) {
		t.Fatal("executor called while no job was claimed")
		return RemoteJobResult{}, nil
	}), now)
	service.wait = func(_ context.Context, delay time.Duration) error {
		if delay != 5*time.Second {
			t.Fatalf("idle wait=%s; want validated server delay of 5s", delay)
		}
		cancel()
		return context.Canceled
	}
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v after cancellation", err)
	}
	if control.heartbeatCalls != 1 || control.claimCalls != 1 || control.progressCalls != 0 || control.resultCalls != 0 {
		t.Fatalf("service calls heartbeat=%d claim=%d progress=%d result=%d", control.heartbeatCalls, control.claimCalls, control.progressCalls, control.resultCalls)
	}
}

func TestServiceExecutesOnlyClaimedDiagnosticAndReportsProgressThenResult(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestClaimedJob(now, "status")
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, serviceTestExecutorFunc(func(ctx context.Context, job RemoteJob) (RemoteJobResult, error) {
		if ctx.Err() != nil || job.State != "running" || job.Phase != "checking" || job.Progress != 25 || job.Kind != "status" {
			t.Fatalf("executor received unexpected job %#v, ctx=%v", job, ctx.Err())
		}
		return RemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "ready", WorkloadEpoch: 7,
			ProfileID: job.ProfileID, ObservedAt: now}, nil
	}), now)
	service.wait = func(context.Context, time.Duration) error {
		t.Fatal("service waited after test cancellation")
		return nil
	}
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if control.heartbeatCalls != 1 || control.claimCalls != 1 || control.progressCalls != 1 || control.resultCalls != 1 {
		t.Fatalf("service calls heartbeat=%d claim=%d progress=%d result=%d", control.heartbeatCalls, control.claimCalls, control.progressCalls, control.resultCalls)
	}
	if control.reportedState != "succeeded" || control.reportedResult.Code != "ok" || control.reportedResult.ProfileID != claimed.ProfileID {
		t.Fatalf("unexpected terminal result state=%q result=%#v", control.reportedState, control.reportedResult)
	}
}

func TestServiceSanitizesMalformedExecutorOutcome(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestClaimedJob(now, "preflight")
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, serviceTestExecutorFunc(func(context.Context, RemoteJob) (RemoteJobResult, error) {
		return RemoteJobResult{Code: "ok", ProfileID: "different-profile", Platform: "unknown"}, nil
	}), now)
	service.wait = func(context.Context, time.Duration) error {
		t.Fatal("service waited after test cancellation")
		return nil
	}
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if control.reportedState != "failed" || control.reportedResult != (RemoteJobResult{Code: "preflight_failed"}) {
		t.Fatalf("malformed executor outcome was not reduced to a fixed failure: state=%q result=%#v", control.reportedState, control.reportedResult)
	}
}

func TestServiceStopUsesOnlyDedicatedSuccessfulResult(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestStopClaimedJob(now)
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	executor := &serviceTestStopExecutor{}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, executor, now)
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if executor.calls != 1 || control.stopResultCalls != 1 || control.resultCalls != 0 || control.reportedStopResult.Code != "stopped" ||
		control.reportedStopResult.RuntimeState != "stopped" || control.reportedStopResult.WorkloadEpoch != claimed.WorkloadEpoch {
		t.Fatalf("remote stop was not completed through its strict result route: executor=%d stop=%d generic=%d result=%#v",
			executor.calls, control.stopResultCalls, control.resultCalls, control.reportedStopResult)
	}
}

func TestServiceReturnStopUsesPermitAndPreservesStagingFence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestStopClaimedJob(now)
	claimed.PlacementJobKind = minecraftremote.JobReturn
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	executor := &serviceTestStopExecutor{}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, executor, now)
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if executor.calls != 1 || control.stopResultCalls != 1 || control.resultCalls != 0 ||
		!validServiceStopJob(control.progressedJob) || !validMinecraftRemoteStopResponse(control.stopResponse, control.progressedJob) ||
		control.stopResponse.Placement.Phase != string(minecraftremote.PhaseStagingReturn) ||
		control.stopResponse.Placement.JobKind != string(minecraftremote.JobReturn) {
		t.Fatalf("return stop did not preserve its staging fence: executor=%d stop=%d generic=%d response=%#v",
			executor.calls, control.stopResultCalls, control.resultCalls, control.stopResponse)
	}
}

func TestServiceStopFailureLeavesJobForUncertaintyExpiry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestStopClaimedJob(now)
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	executor := &serviceTestStopExecutor{err: errors.New("ambiguous target result")}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, executor, now)
	if err := service.Run(ctx); !errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("ambiguous stop error=%v", err)
	}
	if executor.calls != 1 || control.stopResultCalls != 0 || control.resultCalls != 0 {
		t.Fatalf("ambiguous stop was converted to a terminal result: executor=%d stop=%d generic=%d",
			executor.calls, control.stopResultCalls, control.resultCalls)
	}
}

func TestServiceDispatchesPlacementBoundStatusOnlyToReconciliationExecutor(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestReconciliationClaimedJob(now)
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	executor := &serviceTestReconciliationExecutor{result: RemoteJobResult{Code: "ok", RuntimeState: "running", HealthState: "ready",
		WorkloadEpoch: claimed.WorkloadEpoch, ProfileID: claimed.ProfileID, ObservedAt: now}}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, executor, now)
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if executor.reconciliationCalls != 1 || executor.diagnosticCalls != 0 || control.reportedState != "succeeded" ||
		control.reportedResult.RuntimeState != "running" || control.reportedResult.WorkloadEpoch != claimed.WorkloadEpoch ||
		control.progressedJob.PlacementJobID != claimed.PlacementJobID || control.resultCalls != 1 {
		t.Fatalf("reconciliation job dispatch was not isolated: executor=%#v state=%q result=%#v control=%#v",
			executor, control.reportedState, control.reportedResult, control)
	}
}

func TestServiceReportsBoundUnavailableForReconciliationSocketFailure(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestReconciliationClaimedJob(now)
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	executor := &serviceTestReconciliationExecutor{err: errors.New("private socket failure detail")}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, executor, now)
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	want := unavailableReconciliationStatusResult(control.progressedJob)
	if executor.reconciliationCalls != 1 || executor.diagnosticCalls != 0 || control.reportedState != "failed" ||
		control.reportedResult != want || control.progressedJob.PlacementJobKind != "remote-stop" || control.resultCalls != 1 {
		t.Fatalf("socket failure was not reduced to a bound unresolved result: executor=%#v state=%q result=%#v want=%#v",
			executor, control.reportedState, control.reportedResult, want)
	}
}

func TestServiceSanitizesMalformedReconciliationResultToBoundUnavailable(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestReconciliationClaimedJob(now)
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	executor := &serviceTestReconciliationExecutor{result: RemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "ready",
		WorkloadEpoch: claimed.WorkloadEpoch, ProfileID: claimed.ProfileID, ObservedAt: now}}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, executor, now)
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if control.reportedState != "failed" || control.reportedResult != unavailableReconciliationStatusResult(control.progressedJob) ||
		executor.diagnosticCalls != 0 || control.resultCalls != 1 {
		t.Fatalf("malformed target observation escaped sanitization: state=%q result=%#v executor=%#v", control.reportedState, control.reportedResult, executor)
	}
}

func TestServiceCancellationDuringReconciliationDoesNotReportTerminalState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestReconciliationClaimedJob(now)
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	executor := &serviceTestReconciliationExecutor{result: RemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unready",
		WorkloadEpoch: claimed.WorkloadEpoch, ProfileID: claimed.ProfileID, ObservedAt: now}, onExecute: cancel}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, executor, now)
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() after cancellation = %v", err)
	}
	if executor.reconciliationCalls != 1 || executor.diagnosticCalls != 0 || control.resultCalls != 0 {
		t.Fatalf("cancelled reconciliation produced a terminal request: executor=%#v results=%d", executor, control.resultCalls)
	}
}

func TestServiceWithoutReconciliationExecutorNeverFallsBackToDiagnostics(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	claimed := serviceTestReconciliationClaimedJob(now)
	control.claim = func() (RemoteJob, time.Duration, bool, error) { return claimed, 0, true, nil }
	diagnosticCalls := 0
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, serviceTestExecutorFunc(func(context.Context, RemoteJob) (RemoteJobResult, error) {
		diagnosticCalls++
		return RemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unready", ProfileID: claimed.ProfileID,
			WorkloadEpoch: claimed.WorkloadEpoch, ObservedAt: now}, nil
	}), now)
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if diagnosticCalls != 0 || control.reportedState != "failed" || control.reportedResult != unavailableReconciliationStatusResult(control.progressedJob) {
		t.Fatalf("missing socket executor fell back to systemd diagnostics: diagnosticCalls=%d state=%q result=%#v",
			diagnosticCalls, control.reportedState, control.reportedResult)
	}
}

func TestServiceRetriesControlRequestFailureAndStopsOnCancellation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := &serviceTestControl{now: now, cancel: cancel}
	control.claim = func() (RemoteJob, time.Duration, bool, error) {
		return RemoteJob{}, 0, false, ErrControlUnavailable
	}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, serviceTestExecutorFunc(func(context.Context, RemoteJob) (RemoteJobResult, error) {
		t.Fatal("executor called after a failed claim")
		return RemoteJobResult{}, nil
	}), now)
	service.wait = func(_ context.Context, delay time.Duration) error {
		if delay != serviceHeartbeatRetry {
			t.Fatalf("request-failure wait=%s; want %s", delay, serviceHeartbeatRetry)
		}
		cancel()
		return context.Canceled
	}
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v after cancellation", err)
	}
	if control.heartbeatCalls != 1 || control.claimCalls != 1 || control.progressCalls != 0 || control.resultCalls != 0 {
		t.Fatalf("service calls heartbeat=%d claim=%d progress=%d result=%d", control.heartbeatCalls, control.claimCalls, control.progressCalls, control.resultCalls)
	}
}

func TestServiceExitsWithoutNetworkWorkWhenAlreadyCancelled(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	control := &serviceTestControl{now: now}
	service := newServiceTest(t, control, &serviceTestHeartbeat{value: serviceTestHeartbeatValue(now)}, serviceTestExecutorFunc(func(context.Context, RemoteJob) (RemoteJobResult, error) {
		return RemoteJobResult{}, nil
	}), now)
	if err := service.Run(ctx); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if control.heartbeatCalls != 0 || control.claimCalls != 0 {
		t.Fatalf("cancelled service sent requests: heartbeat=%d claim=%d", control.heartbeatCalls, control.claimCalls)
	}
}

func newServiceTest(t *testing.T, control *serviceTestControl, heartbeat HeartbeatSource, executor JobExecutor, now time.Time) *Service {
	t.Helper()
	service, err := NewService(control, heartbeat, executor)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	return service
}

func serviceTestHeartbeatValue(now time.Time) RunnerHeartbeat {
	return RunnerHeartbeat{RunnerVersion: "1.2.3", HearthsideVersion: "1.2.3", Platform: "linux-amd64",
		Capabilities: []string{"preflight", "status"}, ProfileID: "paper-main", RuntimeState: "stopped", HealthState: "ready",
		WorkloadEpoch: 7, ObservedAt: now}
}

func serviceTestClaimedJob(now time.Time, kind string) RemoteJob {
	return RemoteJob{JobID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", RunnerID: "runner-test", ProfileID: "paper-main", Kind: kind,
		State: "leased", Phase: "claimed", AttemptCount: 1, LeaseID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		LeaseExpiresAt: now.Add(90 * time.Second), CreatedAt: now.Add(-time.Minute), UpdatedAt: now}
}

func serviceTestReconciliationClaimedJob(now time.Time) RemoteJob {
	job := serviceTestClaimedJob(now, "status")
	job.PlacementRevision, job.WorkloadEpoch = 14, 9
	job.PlacementJobID, job.PlacementJobKind, job.PlacementPhase = "cccccccccccccccccccccccccccccccc", "remote-stop", "uncertain"
	return job
}

func serviceTestStopClaimedJob(now time.Time) RemoteJob {
	permit := &minecraftremote.RemoteStopPermit{Version: minecraftremote.RemoteStopPermitVersion, Purpose: minecraftremote.RemoteStopPermitPurpose,
		PermitID: "cccccccccccccccccccccccccccccccc", OwnerID: "dddddddddddddddddddddddddddddddd", TargetID: "runner-test",
		ProfileID: "paper-main", JobID: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", Epoch: 8,
		IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Add(time.Minute).Unix(), SigningKeyID: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}
	return RemoteJob{JobID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", RunnerID: "runner-test", ProfileID: "paper-main", Kind: "stop",
		State: "leased", Phase: "claimed", AttemptCount: 1, LeaseID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		LeaseExpiresAt: now.Add(90 * time.Second), CreatedAt: now.Add(-time.Minute), UpdatedAt: now,
		PlacementRevision: 7, WorkloadEpoch: 8, PlacementJobID: permit.JobID, PlacementJobKind: "remote-stop",
		PlacementPhase: "stopping-target", StopPermit: permit, StopPermitSignature: "signed-permit"}
}

type serviceTestHeartbeat struct{ value RunnerHeartbeat }

func (source *serviceTestHeartbeat) ReadHeartbeat(context.Context) (RunnerHeartbeat, error) {
	return source.value, nil
}

type serviceTestExecutorFunc func(context.Context, RemoteJob) (RemoteJobResult, error)

func (execute serviceTestExecutorFunc) Execute(ctx context.Context, job RemoteJob) (RemoteJobResult, error) {
	return execute(ctx, job)
}

type serviceTestReconciliationExecutor struct {
	reconciliationCalls int
	diagnosticCalls     int
	result              RemoteJobResult
	err                 error
	onExecute           func()
}

func (executor *serviceTestReconciliationExecutor) Execute(context.Context, RemoteJob) (RemoteJobResult, error) {
	executor.diagnosticCalls++
	return RemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unready"}, nil
}

func (executor *serviceTestReconciliationExecutor) ExecuteRemoteReconciliationStatus(_ context.Context, _ RemoteJob) (RemoteJobResult, error) {
	executor.reconciliationCalls++
	if executor.onExecute != nil {
		executor.onExecute()
	}
	return executor.result, executor.err
}

type serviceTestStopExecutor struct {
	calls int
	err   error
}

func (executor *serviceTestStopExecutor) Execute(context.Context, RemoteJob) (RemoteJobResult, error) {
	return RemoteJobResult{}, errors.New("diagnostic execution is not expected")
}

func (executor *serviceTestStopExecutor) ExecuteRemoteStop(context.Context, RemoteJob) error {
	executor.calls++
	return executor.err
}

type serviceTestControl struct {
	now                time.Time
	cancel             context.CancelFunc
	heartbeatCalls     int
	claimCalls         int
	progressCalls      int
	resultCalls        int
	stopResultCalls    int
	reportedState      string
	reportedResult     RemoteJobResult
	reportedStopResult RemoteStopResult
	stopResponse       MinecraftRemoteStopResponse
	claim              func() (RemoteJob, time.Duration, bool, error)
	progressedJob      RemoteJob
	lastHeartbeat      RunnerHeartbeat
	lastProgress       int
}

func (control *serviceTestControl) Heartbeat(_ context.Context, heartbeat RunnerHeartbeat) (RunnerHeartbeatReceipt, error) {
	control.heartbeatCalls++
	control.lastHeartbeat = heartbeat
	return RunnerHeartbeatReceipt{AcceptedAt: control.now, RunnerState: "active", NextPollSeconds: 30}, nil
}

func (control *serviceTestControl) Claim(context.Context) (RemoteJob, time.Duration, bool, error) {
	control.claimCalls++
	if control.claim == nil {
		return RemoteJob{}, 0, false, errors.New("claim response is not configured")
	}
	return control.claim()
}

func (control *serviceTestControl) ReportProgress(_ context.Context, job RemoteJob, progress int) (RemoteJob, error) {
	control.progressCalls++
	control.lastProgress = progress
	if progress != 25 || job.State != "leased" {
		return RemoteJob{}, ErrControlUnavailable
	}
	updated := job
	updated.State, updated.Phase, updated.Progress = "running", "checking", progress
	if job.Kind == "stop" {
		updated.Phase = "stopping"
	}
	updated.UpdatedAt = control.now.Add(time.Second)
	updated.LeaseExpiresAt = updated.UpdatedAt.Add(90 * time.Second)
	control.progressedJob = updated
	return updated, nil
}

func (control *serviceTestControl) ReportStopResult(_ context.Context, job RemoteJob, result RemoteStopResult) (MinecraftRemoteStopResponse, error) {
	control.stopResultCalls++
	if !reflect.DeepEqual(job, control.progressedJob) || !validRemoteStopResult(job, result) {
		return MinecraftRemoteStopResponse{}, ErrControlUnavailable
	}
	control.reportedStopResult = result
	updatedAt := control.now.Add(5 * time.Second)
	finishedAt := updatedAt
	response := MinecraftRemoteStopResponse{Replayed: false}
	response.Placement.ProfileID, response.Placement.ActiveLocation = job.ProfileID, "remote"
	response.Placement.TargetID, response.Placement.RuntimeState = job.RunnerID, "stopped"
	response.Placement.Phase, response.Placement.Epoch, response.Placement.Revision = "idle", job.WorkloadEpoch, job.PlacementRevision+1
	if job.PlacementJobKind == minecraftremote.JobReturn {
		response.Placement.Phase, response.Placement.JobKind = string(minecraftremote.PhaseStagingReturn), string(minecraftremote.JobReturn)
	}
	response.Job = struct {
		JobID             string     `json:"jobId"`
		RunnerID          string     `json:"runnerId"`
		ProfileID         string     `json:"profileId"`
		Kind              string     `json:"kind"`
		State             string     `json:"state"`
		Phase             string     `json:"phase"`
		Progress          int        `json:"progress"`
		PlacementJobID    string     `json:"placementJobId"`
		PlacementJobKind  string     `json:"placementJobKind"`
		PlacementPhase    string     `json:"placementPhase"`
		PlacementRevision uint64     `json:"placementRevision"`
		WorkloadEpoch     uint64     `json:"workloadEpoch"`
		CreatedAt         time.Time  `json:"createdAt"`
		UpdatedAt         time.Time  `json:"updatedAt"`
		FinishedAt        *time.Time `json:"finishedAt,omitempty"`
	}{JobID: job.JobID, RunnerID: job.RunnerID, ProfileID: job.ProfileID, Kind: "stop", State: "succeeded", Phase: "completed", Progress: 100,
		PlacementJobID: job.PlacementJobID, PlacementJobKind: string(job.PlacementJobKind), PlacementPhase: string(job.PlacementPhase),
		PlacementRevision: job.PlacementRevision, WorkloadEpoch: job.WorkloadEpoch, CreatedAt: job.CreatedAt, UpdatedAt: updatedAt, FinishedAt: &finishedAt}
	control.stopResponse = response
	if control.cancel != nil {
		control.cancel()
	}
	return response, nil
}

func (control *serviceTestControl) ReportResult(_ context.Context, job RemoteJob, state string, result RemoteJobResult) (RemoteJob, error) {
	control.resultCalls++
	if !reflect.DeepEqual(job, control.progressedJob) || (state != "succeeded" && state != "failed") {
		return RemoteJob{}, ErrControlUnavailable
	}
	control.reportedState, control.reportedResult = state, result
	updated := job
	updated.State, updated.Phase, updated.Progress = state, "failed", 99
	if state == "succeeded" {
		updated.Phase, updated.Progress = "completed", 100
	}
	updated.LeaseID, updated.LeaseExpiresAt = "", time.Time{}
	updated.UpdatedAt = control.now.Add(5 * time.Second)
	updated.FinishedAt = &updated.UpdatedAt
	updated.Result = result
	if control.cancel != nil {
		control.cancel()
	}
	return updated, nil
}
