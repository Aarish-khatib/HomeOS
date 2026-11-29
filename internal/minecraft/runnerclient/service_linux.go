package runnerclient

import (
	"context"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	serviceHeartbeatRetry = 5 * time.Second
	serviceJobTimeout     = 30 * time.Second
	serviceStopTimeout    = 60 * time.Second
)

// ServiceControl is the runner's fixed authenticated control surface. It has
// no generic task, process, filesystem, or lifecycle operation.
type ServiceControl interface {
	Heartbeat(context.Context, RunnerHeartbeat) (RunnerHeartbeatReceipt, error)
	Claim(context.Context) (RemoteJob, time.Duration, bool, error)
	ReportProgress(context.Context, RemoteJob, int) (RemoteJob, error)
	ReportResult(context.Context, RemoteJob, string, RemoteJobResult) (RemoteJob, error)
	ReportStopResult(context.Context, RemoteJob, RemoteStopResult) (MinecraftRemoteStopResponse, error)
}

// HeartbeatSource provides locally collected, bounded diagnostic facts.
type HeartbeatSource interface {
	ReadHeartbeat(context.Context) (RunnerHeartbeat, error)
}

// JobExecutor implements only the status and preflight facts represented by
// RemoteJobResult. Implementations must honor the supplied deadline and must
// not start, stop, or modify a Minecraft server.
type JobExecutor interface {
	Execute(context.Context, RemoteJob) (RemoteJobResult, error)
}

// RemoteStopExecutor implements the sole mutating runner action. A failed or
// ambiguous stop is deliberately left leased for expiry and reconciliation.
type RemoteStopExecutor interface {
	ExecuteRemoteStop(context.Context, RemoteJob) error
}

// RemoteReconciliationStatusExecutor runs only a placement-bound, read-only
// status observation. It must not fall back to the ordinary systemd-only
// diagnostic collector when the target socket is unavailable.
type RemoteReconciliationStatusExecutor interface {
	ExecuteRemoteReconciliationStatus(context.Context, RemoteJob) (RemoteJobResult, error)
}

// Service polls HomeOS and executes only the two read-only diagnostics
// accepted by ControlClient. Heartbeats and claim retries use protocol-fixed
// intervals; the only dynamic poll interval is the client's validated
// server-provided Retry-After delay.
type Service struct {
	control            ServiceControl
	heartbeatSource    HeartbeatSource
	executor           JobExecutor
	now                func() time.Time
	wait               func(context.Context, time.Duration) error
	heartbeatInterval  time.Duration
	errorRetryInterval time.Duration
}

// NewService returns a bounded diagnostic service for one paired runner.
func NewService(control ServiceControl, heartbeatSource HeartbeatSource, executor JobExecutor) (*Service, error) {
	if control == nil || heartbeatSource == nil || executor == nil {
		return nil, ErrControlUnavailable
	}
	return &Service{
		control: control, heartbeatSource: heartbeatSource, executor: executor,
		now: time.Now, wait: waitServiceContext,
		heartbeatInterval: 30 * time.Second, errorRetryInterval: serviceHeartbeatRetry,
	}, nil
}

// Run sends an initial heartbeat, polls for read-only jobs, and exits cleanly
// when its context is cancelled. Transient transport errors are retried with
// a five-second delay; an invalid claimed job or failed lease update stops the
// process so systemd can restart it without executing unverified work.
func (service *Service) Run(ctx context.Context) error {
	if service == nil || service.control == nil || service.heartbeatSource == nil || service.executor == nil ||
		ctx == nil || service.now == nil || service.wait == nil || service.heartbeatInterval <= 0 || service.errorRetryInterval <= 0 {
		return ErrControlUnavailable
	}
	var nextHeartbeat time.Time
	var nextPoll time.Time
	for {
		if ctx.Err() != nil {
			return nil
		}
		now := service.now().UTC()
		if now.IsZero() {
			return ErrControlUnavailable
		}
		if nextHeartbeat.IsZero() || !now.Before(nextHeartbeat) {
			interval, err := service.sendHeartbeat(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				interval = service.errorRetryInterval
			}
			nextHeartbeat = service.now().UTC().Add(interval)
		}
		if ctx.Err() != nil {
			return nil
		}
		now = service.now().UTC()
		if nextPoll.IsZero() || !now.Before(nextPoll) {
			job, retryAfter, found, err := service.control.Claim(ctx)
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				nextPoll = now.Add(service.errorRetryInterval)
			} else if found {
				if !validServiceClaim(job) {
					return ErrControlUnavailable
				}
				if err := service.executeJob(ctx, job); err != nil {
					if ctx.Err() != nil {
						return nil
					}
					return err
				}
				nextPoll = service.now().UTC()
			} else {
				if retryAfter <= 0 || retryAfter > 60*time.Second {
					retryAfter = service.errorRetryInterval
				}
				nextPoll = now.Add(retryAfter)
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		waitFor := nextHeartbeat.Sub(service.now().UTC())
		if untilPoll := nextPoll.Sub(service.now().UTC()); untilPoll < waitFor {
			waitFor = untilPoll
		}
		if waitFor < 0 {
			waitFor = 0
		}
		if err := service.wait(ctx, waitFor); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return ErrControlUnavailable
		}
	}
}

func (service *Service) sendHeartbeat(ctx context.Context) (time.Duration, error) {
	heartbeat, err := service.heartbeatSource.ReadHeartbeat(ctx)
	if err != nil {
		return 0, ErrControlUnavailable
	}
	receipt, err := service.control.Heartbeat(ctx, heartbeat)
	if err != nil || receipt.AcceptedAt.IsZero() || (receipt.RunnerState != "active" && receipt.RunnerState != "paused") || receipt.NextPollSeconds != 30 {
		return 0, ErrControlUnavailable
	}
	return time.Duration(receipt.NextPollSeconds) * time.Second, nil
}

func (service *Service) executeJob(ctx context.Context, claimed RemoteJob) error {
	active, err := service.control.ReportProgress(ctx, claimed, 25)
	if err != nil || !validServiceProgress(active, claimed) {
		return ErrControlUnavailable
	}
	if active.Kind == "stop" {
		stopExecutor, ok := service.executor.(RemoteStopExecutor)
		if !ok || active.StopPermit == nil || !validServiceStopJob(active) {
			return ErrControlUnavailable
		}
		executionContext, cancel := context.WithTimeout(ctx, serviceStopTimeout)
		executionErr := stopExecutor.ExecuteRemoteStop(executionContext, active)
		executionContextErr := executionContext.Err()
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if executionErr != nil || executionContextErr != nil {
			// Never send a generic terminal failure for a remote stop. Its
			// target may have stopped despite a lost response; lease expiry
			// moves the placement and journal to uncertainty atomically.
			return ErrControlUnavailable
		}
		result := RemoteStopResult{Code: "stopped", RuntimeState: "stopped", ProfileID: active.ProfileID,
			WorkloadEpoch: active.WorkloadEpoch}
		acknowledgement, err := service.control.ReportStopResult(ctx, active, result)
		if err != nil || !validMinecraftRemoteStopResponse(acknowledgement, active) {
			return ErrControlUnavailable
		}
		return nil
	}
	if IsPlacementBoundReconciliationStatusJob(active) {
		statusExecutor, ok := service.executor.(RemoteReconciliationStatusExecutor)
		var result RemoteJobResult
		var executionErr error
		executionContext, cancel := context.WithTimeout(ctx, serviceJobTimeout)
		if !ok {
			executionErr = ErrControlUnavailable
		} else {
			result, executionErr = statusExecutor.ExecuteRemoteReconciliationStatus(executionContext, active)
		}
		executionContextErr := executionContext.Err()
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if executionErr == nil && executionContextErr != nil {
			executionErr = executionContextErr
		}
		state := "succeeded"
		if executionErr != nil || !validRemoteJobResult(active, state, result) {
			state = "failed"
			result = unavailableReconciliationStatusResult(active)
		}
		updated, err := service.control.ReportResult(ctx, active, state, result)
		if err != nil || !validServiceTerminal(updated, active, state, result) {
			return ErrControlUnavailable
		}
		return nil
	}
	executionContext, cancel := context.WithTimeout(ctx, serviceJobTimeout)
	result, executionErr := service.executor.Execute(executionContext, active)
	executionContextErr := executionContext.Err()
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if executionErr == nil && executionContextErr != nil {
		executionErr = executionContextErr
	}
	state := "succeeded"
	if executionErr != nil || !validRemoteJobResult(active, state, result) {
		state = "failed"
		code := "unavailable"
		if active.Kind == "preflight" {
			code = "preflight_failed"
		}
		result = RemoteJobResult{Code: code}
	}
	updated, err := service.control.ReportResult(ctx, active, state, result)
	if err != nil || !validServiceTerminal(updated, active, state, result) {
		return ErrControlUnavailable
	}
	return nil
}

func validServiceClaim(job RemoteJob) bool {
	placementValid := (job.Kind == "status" && (emptyPlacementFields(job) || IsPlacementBoundReconciliationStatusJob(job))) ||
		(job.Kind == "preflight" && emptyPlacementFields(job)) || (job.Kind == "stop" && validServiceStopJob(job))
	return placementValid && runnerIDPattern.MatchString(job.RunnerID) && job.RunnerID != "local" &&
		job.State == "leased" && job.Phase == "claimed" &&
		controlJobIDPattern.MatchString(job.JobID) && controlJobIDPattern.MatchString(job.LeaseID) &&
		controlProfilePattern.MatchString(job.ProfileID) && job.Progress == 0 && job.AttemptCount >= 1 && job.AttemptCount <= 10 &&
		!job.CreatedAt.IsZero() && !job.UpdatedAt.IsZero() && !job.UpdatedAt.Before(job.CreatedAt) &&
		!job.LeaseExpiresAt.IsZero() && job.LeaseExpiresAt.After(job.UpdatedAt) && job.LeaseExpiresAt.Sub(job.UpdatedAt) <= 90*time.Second &&
		job.FinishedAt == nil && job.Result == (RemoteJobResult{})
}

func validServiceStopJob(job RemoteJob) bool {
	if job.Kind != "stop" || job.PlacementRevision == 0 || job.WorkloadEpoch == 0 ||
		!controlJobIDPattern.MatchString(job.PlacementJobID) ||
		(job.PlacementJobKind != minecraftremote.JobRemoteStop && job.PlacementJobKind != minecraftremote.JobReturn) ||
		job.PlacementPhase != minecraftremote.PhaseStoppingTarget ||
		job.Permit != nil || job.PermitSignature != "" || job.BackupID != "" || job.BackupSHA256 != "" || job.BackupBytes != 0 ||
		job.StopPermit == nil || job.StopPermitSignature == "" {
		return false
	}
	permit := *job.StopPermit
	return minecraftremote.ValidateRemoteStopPermit(permit) == nil && permit.TargetID == job.RunnerID &&
		permit.ProfileID == job.ProfileID && permit.JobID == job.PlacementJobID && permit.Epoch == job.WorkloadEpoch
}

func validServiceProgress(updated, original RemoteJob) bool {
	wantPhase := "checking"
	if original.Kind == "stop" {
		wantPhase = "stopping"
	}
	placementMatches := emptyPlacementFields(updated)
	if IsPlacementBoundReconciliationStatusJob(original) {
		placementMatches = sameRemoteJobPlacement(updated, original)
	}
	return updated.JobID == original.JobID && updated.RunnerID == original.RunnerID && updated.ProfileID == original.ProfileID &&
		updated.Kind == original.Kind && updated.State == "running" && updated.Phase == wantPhase && updated.Progress == 25 &&
		updated.LeaseID == original.LeaseID && updated.LeaseExpiresAt.After(updated.UpdatedAt) &&
		updated.LeaseExpiresAt.Sub(updated.UpdatedAt) <= 90*time.Second && updated.CreatedAt.Equal(original.CreatedAt) &&
		updated.UpdatedAt.After(original.UpdatedAt) && !updated.UpdatedAt.After(original.LeaseExpiresAt) &&
		updated.AttemptCount == original.AttemptCount && updated.FinishedAt == nil &&
		((original.Kind == "status" || original.Kind == "preflight") && placementMatches ||
			original.Kind == "stop" && validServiceStopJob(updated) && sameRemoteJobPlacement(updated, original)) &&
		updated.Result == (RemoteJobResult{})
}

func validServiceTerminal(updated, original RemoteJob, state string, result RemoteJobResult) bool {
	wantState, wantPhase, wantProgress := "failed", "failed", 99
	if state == "succeeded" {
		wantState, wantPhase, wantProgress = "succeeded", "completed", 100
	} else if state != "failed" {
		return false
	}
	placementMatches := emptyPlacementFields(updated)
	if IsPlacementBoundReconciliationStatusJob(original) {
		placementMatches = sameRemoteJobPlacement(updated, original)
	}
	return updated.JobID == original.JobID && updated.RunnerID == original.RunnerID && updated.ProfileID == original.ProfileID &&
		updated.Kind == original.Kind && updated.State == wantState && updated.Phase == wantPhase && updated.Progress == wantProgress &&
		updated.LeaseID == "" && updated.LeaseExpiresAt.IsZero() && updated.CreatedAt.Equal(original.CreatedAt) &&
		updated.UpdatedAt.After(original.UpdatedAt) && updated.AttemptCount == original.AttemptCount &&
		updated.FinishedAt != nil && updated.FinishedAt.Equal(updated.UpdatedAt) && placementMatches &&
		sameRemoteJobResult(updated.Result, result)
}

func unavailableReconciliationStatusResult(job RemoteJob) RemoteJobResult {
	return RemoteJobResult{Code: "unavailable", RuntimeState: "unknown", HealthState: "unknown",
		WorkloadEpoch: job.WorkloadEpoch, ProfileID: job.ProfileID}
}

func waitServiceContext(ctx context.Context, delay time.Duration) error {
	if delay < 0 {
		delay = 0
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
