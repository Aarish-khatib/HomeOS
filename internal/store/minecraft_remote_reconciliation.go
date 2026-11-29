package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

const minecraftRemoteReconciliationFreshness = 30 * time.Second

// MinecraftRemoteReconciliationEnqueueRequest binds an owner-confirmed read-only
// status request to the exact unresolved remote-stop workflow.
type MinecraftRemoteReconciliationEnqueueRequest struct {
	OwnerSubject     string
	DeviceID         string
	RunnerID         string
	ProfileID        string
	RequestID        string
	RequestKey       string
	RequestDigest    string
	ExpectedRevision uint64
	ExpectedEpoch    uint64
	PlacementJobID   string
	Audit            AuditEvent
}

// MinecraftRemoteReconciliationEnqueueResult contains the status job and the
// current durable placement. The placement may be one revision newer than the
// caller's snapshot when an expired stop is promoted to uncertain.
type MinecraftRemoteReconciliationEnqueueResult struct {
	RemoteJob MinecraftRemoteJob
	Placement minecraftremote.Placement
	Replayed  bool
}

// MinecraftRemoteReconciliationLocalEvidence is a fixed local Hearthside
// observation. The store treats invalid, stale, or inconsistent evidence as
// absent; it never trusts a caller-supplied stopped boolean.
type MinecraftRemoteReconciliationLocalEvidence struct {
	ProfileID          string
	RuntimeState       string
	ObservedAt         time.Time
	SystemdActiveState string
	CgroupVerified     bool
	JavaProcessInUnit  bool
}

// MinecraftRemoteReconciliationCompletionRequest carries the authenticated
// runner proof, exact status-job lease, signed target result, and optional local
// stopped evidence obtained through the trusted Hearthside reader.
type MinecraftRemoteReconciliationCompletionRequest struct {
	Proof         MinecraftRunnerNodeProof
	JobID         string
	LeaseID       string
	Result        MinecraftRemoteJobResult
	LocalEvidence *MinecraftRemoteReconciliationLocalEvidence
}

// MinecraftRemoteReconciliationCompletionResult returns the terminal status
// job and the current placement from the same committed transaction.
type MinecraftRemoteReconciliationCompletionResult struct {
	RemoteJob MinecraftRemoteJob
	Placement minecraftremote.Placement
	Replayed  bool
}

// EnqueueMinecraftRemoteReconciliation inserts one immutable, placement-bound
// read-only status job. An expired stopping-target workflow is promoted to
// uncertain in this transaction only when its stop lease is no longer live.
func (s *Store) EnqueueMinecraftRemoteReconciliation(ctx context.Context,
	request MinecraftRemoteReconciliationEnqueueRequest, now time.Time) (MinecraftRemoteReconciliationEnqueueResult, error) {
	if now.IsZero() || !validMinecraftRemoteReconciliationEnqueueRequest(request) {
		return MinecraftRemoteReconciliationEnqueueResult{}, ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, errors.New("Minecraft remote reconciliation transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE household_users SET updated_at=updated_at WHERE subject=?`, request.OwnerSubject); err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, ErrMinecraftRemoteJobUnavailable
	}
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, ErrMinecraftRemoteJobUnavailable
	}
	var runnerOwner, runnerState string
	if err := tx.QueryRowContext(ctx, `SELECT owner_subject,state FROM homeos_minecraft_runners WHERE runner_id=?`, request.RunnerID).Scan(&runnerOwner, &runnerState); err != nil || runnerOwner != request.OwnerSubject {
		return MinecraftRemoteReconciliationEnqueueResult{}, ErrMinecraftRunnerUnavailable
	}

	if existing, scanErr := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+
		` WHERE owner_subject=? AND profile_id=? AND request_key=?`, request.OwnerSubject, request.ProfileID, request.RequestKey)); scanErr == nil {
		if existing.requestDigest != request.RequestDigest || existing.RunnerID != request.RunnerID ||
			!isMinecraftRemoteReconciliationJob(existing) || existing.PlacementJobID != request.PlacementJobID ||
			existing.WorkloadEpoch != request.ExpectedEpoch {
			return MinecraftRemoteReconciliationEnqueueResult{}, ErrMinecraftRemoteJobConflict
		}
		placement, readErr := scanMinecraftPlacementForOwnerTx(ctx, tx, request.OwnerSubject, request.ProfileID)
		if readErr != nil {
			return MinecraftRemoteReconciliationEnqueueResult{}, readErr
		}
		if err := tx.Commit(); err != nil {
			return MinecraftRemoteReconciliationEnqueueResult{}, errors.New("Minecraft remote reconciliation replay could not commit")
		}
		return MinecraftRemoteReconciliationEnqueueResult{RemoteJob: existing, Placement: placement, Replayed: true}, nil
	} else if !errors.Is(scanErr, sql.ErrNoRows) {
		return MinecraftRemoteReconciliationEnqueueResult{}, errors.New("stored Minecraft reconciliation idempotency record is invalid")
	}
	if runnerState != "active" {
		return MinecraftRemoteReconciliationEnqueueResult{}, ErrMinecraftRunnerUnavailable
	}
	if err := requireMinecraftPlacementTarget(ctx, tx, request.OwnerSubject, request.RunnerID); err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, err
	}
	placement, err := scanMinecraftPlacementForOwnerTx(ctx, tx, request.OwnerSubject, request.ProfileID)
	if err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, err
	}
	if placement.Revision != request.ExpectedRevision || placement.Epoch != request.ExpectedEpoch ||
		placement.ProfileID != request.ProfileID || placement.TargetID != request.RunnerID || placement.JobID != request.PlacementJobID ||
		placement.JobKind != minecraftremote.JobRemoteStop || placement.ActiveLocation != minecraftremote.LocationRemote ||
		placement.PendingLocation != "" || placement.RuntimeState != minecraftremote.RuntimeUnknown ||
		(placement.Phase != minecraftremote.PhaseStoppingTarget && placement.Phase != minecraftremote.PhaseUncertain) {
		return MinecraftRemoteReconciliationEnqueueResult{}, ErrMinecraftRemoteJobConflict
	}
	if placement.Phase == minecraftremote.PhaseStoppingTarget {
		if err := promoteExpiredMinecraftRemoteStopTx(ctx, tx, request, placement, now); err != nil {
			return MinecraftRemoteReconciliationEnqueueResult{}, fmt.Errorf("expired stop promotion: %w", err)
		}
		placement, err = scanMinecraftPlacementForOwnerTx(ctx, tx, request.OwnerSubject, request.ProfileID)
		if err != nil || placement.Phase != minecraftremote.PhaseUncertain || placement.Revision != request.ExpectedRevision+1 {
			return MinecraftRemoteReconciliationEnqueueResult{}, ErrMinecraftPlacementConflict
		}
	}
	if placement.Phase != minecraftremote.PhaseUncertain || placement.ActiveLocation != minecraftremote.LocationRemote ||
		placement.PendingLocation != "" || placement.RuntimeState != minecraftremote.RuntimeUnknown ||
		placement.TargetID != request.RunnerID || placement.JobID != request.PlacementJobID || placement.JobKind != minecraftremote.JobRemoteStop {
		return MinecraftRemoteReconciliationEnqueueResult{}, ErrMinecraftRemoteJobConflict
	}
	if err := rejectLiveMinecraftRemoteReconciliationOrStopJobTx(ctx, tx, request, placement, now); err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, fmt.Errorf("reconciliation liveness check: %w", err)
	}
	jobID, err := newMinecraftRemoteJobID()
	if err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, errors.New("Minecraft reconciliation status job ID could not be generated")
	}
	job := MinecraftRemoteJob{
		JobID: jobID, RunnerID: request.RunnerID, ProfileID: request.ProfileID, Kind: MinecraftRemoteJobStatus,
		State: MinecraftRemoteJobQueued, Phase: MinecraftRemoteJobPhaseQueued, Progress: 0,
		PlacementRevision: placement.Revision, WorkloadEpoch: placement.Epoch, PlacementJobID: placement.JobID,
		PlacementJobKind: minecraftremote.JobRemoteStop, PlacementPhase: minecraftremote.PhaseUncertain,
		CreatedAt: now, UpdatedAt: now, ownerSubject: request.OwnerSubject, deviceID: request.DeviceID,
		requestID: request.RequestID, requestKey: request.RequestKey, requestDigest: request.RequestDigest,
	}
	if err := insertMinecraftRemoteJob(ctx, tx, job); err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, fmt.Errorf("reconciliation status insert: %w", err)
	}
	if err := insertAuditTx(ctx, tx, request.Audit); err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, errors.New("Minecraft remote reconciliation request audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteReconciliationEnqueueResult{}, errors.New("Minecraft remote reconciliation transaction could not commit")
	}
	return MinecraftRemoteReconciliationEnqueueResult{RemoteJob: job, Placement: placement}, nil
}

// CompleteMinecraftRemoteReconciliation consumes one signed status result and
// resolves placement only for fresh decisive target evidence plus fresh local
// stopped proof. All other accepted observations finish the status job while
// leaving the uncertain placement untouched.
func (s *Store) CompleteMinecraftRemoteReconciliation(ctx context.Context,
	request MinecraftRemoteReconciliationCompletionRequest, now time.Time) (MinecraftRemoteReconciliationCompletionResult, error) {
	if now.IsZero() || !validMinecraftRemoteReconciliationCompletionRequest(request) {
		return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	request.Result.ObservedAt = request.Result.ObservedAt.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRemoteReconciliationCompletionResult{}, errors.New("Minecraft remote reconciliation completion transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_runners SET updated_at=updated_at WHERE runner_id=?`, request.Proof.RunnerID); err != nil {
		return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRunnerUnavailable
	}
	job, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+
		` WHERE job_id=? AND runner_id=?`, request.JobID, request.Proof.RunnerID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRemoteJobNotFound
	}
	if err != nil {
		return MinecraftRemoteReconciliationCompletionResult{}, errors.New("Minecraft reconciliation status job is invalid")
	}
	if !isMinecraftRemoteReconciliationJob(job) || job.StopPermit != nil || job.StopPermitSignature != "" ||
		job.Permit != nil || job.PermitSignature != "" || job.BackupID != "" || job.BackupSHA256 != "" || job.BackupBytes != 0 ||
		request.Result.ProfileID != job.ProfileID || request.Result.WorkloadEpoch != job.WorkloadEpoch {
		return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	var runnerState string
	if err := tx.QueryRowContext(ctx, `SELECT state FROM homeos_minecraft_runners WHERE runner_id=? AND owner_subject=?`,
		job.RunnerID, job.ownerSubject).Scan(&runnerState); err != nil || runnerState != "active" && runnerState != "paused" {
		return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRunnerUnavailable
	}
	if err := acceptMinecraftRunnerNonceTxAllowPaused(ctx, tx, "", request.Proof.RunnerID,
		request.Proof.RequestID, request.Proof.SignedAt, now, true); err != nil {
		return MinecraftRemoteReconciliationCompletionResult{}, err
	}
	if job.State == MinecraftRemoteJobSucceeded || job.State == MinecraftRemoteJobFailed {
		if job.Result != request.Result {
			return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRemoteJobConflict
		}
		expectedDigest := minecraftRemoteReconciliationResultDigest(job.JobID, request.LeaseID, request.Result)
		var storedDigest string
		if err := tx.QueryRowContext(ctx, `SELECT result_digest FROM minecraft_remote_reconciliation_terminals WHERE job_id=?`, job.JobID).Scan(&storedDigest); err != nil || storedDigest != expectedDigest {
			return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRemoteJobConflict
		}
		placement, readErr := scanMinecraftPlacementForOwnerTx(ctx, tx, job.ownerSubject, job.ProfileID)
		if readErr != nil {
			return MinecraftRemoteReconciliationCompletionResult{}, readErr
		}
		if err := tx.Commit(); err != nil {
			return MinecraftRemoteReconciliationCompletionResult{}, errors.New("Minecraft reconciliation result replay could not commit")
		}
		return MinecraftRemoteReconciliationCompletionResult{RemoteJob: job, Placement: placement, Replayed: true}, nil
	}
	if (job.State != MinecraftRemoteJobLeased && job.State != MinecraftRemoteJobRunning) ||
		job.LeaseID != request.LeaseID || !job.LeaseExpiresAt.After(now) {
		return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRemoteJobNoLease
	}
	current, err := scanMinecraftPlacementForOwnerTx(ctx, tx, job.ownerSubject, job.ProfileID)
	if err != nil || !minecraftRemoteReconciliationPlacementMatchesJob(current, job) {
		return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	targetResolution := classifyMinecraftRemoteReconciliationTarget(request.Result, now)
	// The runner's current status contract does not attest the Hearthside
	// target-profile ID. A v3 ready receipt binds a specific candidate, so a
	// later generic runner status cannot prove that candidate is the running or
	// stopped instance. Keep v3 placements uncertain until Hearthside exposes
	// independently signed target-profile identity in its status response.
	localVerified := targetResolution == "stopped" && current.TargetProfileID == "" &&
		validMinecraftRemoteReconciliationLocalEvidence(request.LocalEvidence, job.ProfileID, now)
	next := current
	resolved := false
	if localVerified {
		evidence := minecraftremote.PlacementEvidence{
			OwnerID: current.OwnerID, ProfileID: current.ProfileID, TargetID: current.TargetID,
			JobID: current.JobID, Epoch: current.Epoch, LocalStopped: true, Now: now,
		}
		action := minecraftremote.ActionReconcileTargetStopped
		if targetResolution == "stopped" {
			evidence.RemoteStopped = true
		} else {
			action = minecraftremote.ActionReconcileTargetRunning
			evidence.RemoteRunning, evidence.TargetReady = true, true
		}
		next, err = minecraftremote.AdvancePlacement(current, action, evidence)
		if err != nil || minecraftremote.ValidatePlacement(next) != nil || next.Phase != minecraftremote.PhaseIdle ||
			next.ActiveLocation != minecraftremote.LocationRemote || next.PendingLocation != "" || next.TargetID != job.RunnerID ||
			next.RuntimeState != minecraftremote.RuntimeState(targetResolution) || next.JobID != "" || next.JobKind != "" ||
			next.PermitID != "" || next.PermitExpiresAt != 0 {
			return MinecraftRemoteReconciliationCompletionResult{}, ErrMinecraftRemoteJobConflict
		}
		if err := persistMinecraftRemoteReconciliationPlacementTx(ctx, tx, job, current, next, action, request.Proof.RequestID, now); err != nil {
			return MinecraftRemoteReconciliationCompletionResult{}, err
		}
		resolved = true
	}
	expectedState := job.State
	terminalState, terminalPhase, progress := MinecraftRemoteJobSucceeded, MinecraftRemoteJobPhaseCompleted, 100
	if request.Result.Code != "ok" {
		terminalState, terminalPhase, progress = MinecraftRemoteJobFailed, MinecraftRemoteJobPhaseFailed, 99
	}
	job.State, job.Phase, job.Progress, job.Result = terminalState, terminalPhase, progress, request.Result
	// The active lease was checked above in this transaction. Terminal remote
	// jobs must clear their lease columns, so persist only a digest binding the
	// exact job, lease, and typed result for signed replay repair.
	job.LeaseID, job.LeaseExpiresAt, job.leaseExpiresAtText = "", time.Time{}, ""
	job.UpdatedAt, job.FinishedAt = now, &now
	if err := persistMinecraftRemoteJobTx(ctx, tx, job, string(expectedState), request.LeaseID); err != nil {
		return MinecraftRemoteReconciliationCompletionResult{}, err
	}
	resultDigest := minecraftRemoteReconciliationResultDigest(job.JobID, request.LeaseID, request.Result)
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_remote_reconciliation_terminals(job_id,result_digest) VALUES(?,?)`, job.JobID, resultDigest); err != nil {
		return MinecraftRemoteReconciliationCompletionResult{}, errors.New("Minecraft reconciliation terminal proof could not be recorded")
	}
	auditResult := "unresolved"
	if resolved {
		auditResult = "success"
	}
	if err := insertAuditTx(ctx, tx, AuditEvent{RequestID: request.Proof.RequestID, ActorSubject: job.ownerSubject,
		DeviceID: job.deviceID, Action: "minecraft.placement.remote-stop.reconcile", Target: job.ProfileID, Result: auditResult}); err != nil {
		return MinecraftRemoteReconciliationCompletionResult{}, errors.New("Minecraft remote reconciliation result audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteReconciliationCompletionResult{}, errors.New("Minecraft remote reconciliation completion could not commit")
	}
	return MinecraftRemoteReconciliationCompletionResult{RemoteJob: job, Placement: next}, nil
}

func minecraftRemoteReconciliationResultDigest(jobID, leaseID string, result MinecraftRemoteJobResult) string {
	encoded, err := json.Marshal(result)
	if err != nil {
		return ""
	}
	return digestMinecraftRemoteJobMaterial("minecraft-remote-reconciliation-terminal:v1\x00" + jobID + "\x00" + leaseID + "\x00" + string(encoded))
}

func validMinecraftRemoteReconciliationEnqueueRequest(request MinecraftRemoteReconciliationEnqueueRequest) bool {
	return validWorkerOwner(request.OwnerSubject) && validRecoveryDeviceID(request.DeviceID) &&
		validMinecraftRunnerID(request.RunnerID) && request.RunnerID != "local" &&
		minecraftPlacementProfilePattern.MatchString(request.ProfileID) &&
		validWorkerText(request.RequestID, 128) && validDataRetentionRequestKey(request.RequestKey) &&
		validWorkerCodeHash(request.RequestDigest) && request.ExpectedRevision > 0 && request.ExpectedEpoch > 0 &&
		request.ExpectedRevision <= mathMaxInt64 && request.ExpectedEpoch <= mathMaxInt64 &&
		minecraftPlacementJobIDPattern.MatchString(request.PlacementJobID) &&
		request.Audit.RequestID == request.RequestID && request.Audit.ActorSubject == request.OwnerSubject &&
		request.Audit.DeviceID == request.DeviceID && request.Audit.Action == "minecraft.placement.remote-stop.reconcile.request" &&
		request.Audit.Target == request.ProfileID && request.Audit.Result == "success"
}

const mathMaxInt64 = uint64(1<<63 - 1)

func validMinecraftRemoteReconciliationCompletionRequest(request MinecraftRemoteReconciliationCompletionRequest) bool {
	if !validMinecraftRunnerNodeProof(request.Proof) || !validMinecraftRemoteJobID(request.JobID) ||
		!validMinecraftRemoteJobID(request.LeaseID) || !minecraftPlacementProfilePattern.MatchString(request.Result.ProfileID) ||
		request.Result.WorkloadEpoch == 0 || request.Result.WorkloadEpoch > mathMaxInt64 ||
		(request.Result.Code != "ok" && request.Result.Code != "unavailable" && request.Result.Code != "preflight_failed") ||
		(request.Result.RuntimeState != "" && request.Result.RuntimeState != "running" && request.Result.RuntimeState != "stopped" && request.Result.RuntimeState != "unknown") ||
		(request.Result.HealthState != "" && request.Result.HealthState != "ready" && request.Result.HealthState != "unready" && request.Result.HealthState != "unknown") ||
		request.Result.BackupID != "" || request.Result.BackupSHA256 != "" || request.Result.BackupBytes != 0 ||
		request.Result.Platform != "" || request.Result.SupportedJavaMajor != 0 || request.Result.AvailableMemoryMiB != 0 ||
		request.Result.AvailableDiskBytes != 0 || request.Result.HearthsideVersion != "" {
		return false
	}
	if request.Result.Code == "ok" {
		if request.Result.RuntimeState == "" || request.Result.HealthState == "" || request.Result.ObservedAt.IsZero() {
			return false
		}
	} else if request.Result.RuntimeState != "" && request.Result.RuntimeState != "unknown" ||
		request.Result.HealthState != "" && request.Result.HealthState != "unknown" {
		return false
	}
	return !request.Result.ObservedAt.IsZero() == (request.Result.ObservedAt.Year() >= 2020 && request.Result.ObservedAt.Year() <= 2200)
}

func isMinecraftRemoteReconciliationJob(job MinecraftRemoteJob) bool {
	return job.Kind == MinecraftRemoteJobStatus && job.PlacementRevision > 0 && job.WorkloadEpoch > 0 &&
		minecraftPlacementJobIDPattern.MatchString(job.PlacementJobID) &&
		job.PlacementJobKind == minecraftremote.JobRemoteStop && job.PlacementPhase == minecraftremote.PhaseUncertain
}

func minecraftRemoteReconciliationPlacementMatchesJob(placement minecraftremote.Placement, job MinecraftRemoteJob) bool {
	return minecraftremote.ValidatePlacement(placement) == nil && placement.OwnerID != "" && placement.ProfileID == job.ProfileID &&
		placement.Revision == job.PlacementRevision && placement.Epoch == job.WorkloadEpoch && placement.ActiveLocation == minecraftremote.LocationRemote &&
		placement.PendingLocation == "" && placement.RuntimeState == minecraftremote.RuntimeUnknown && placement.Phase == minecraftremote.PhaseUncertain &&
		placement.TargetID == job.RunnerID && placement.JobID == job.PlacementJobID && placement.JobKind == minecraftremote.JobRemoteStop &&
		placement.PermitID != "" && placement.PermitExpiresAt > 0
}

func classifyMinecraftRemoteReconciliationTarget(result MinecraftRemoteJobResult, now time.Time) string {
	if result.Code != "ok" || now.IsZero() || result.ObservedAt.IsZero() || result.ObservedAt.After(now.Add(5*time.Second)) ||
		now.Sub(result.ObservedAt) > minecraftRemoteReconciliationFreshness {
		return ""
	}
	if result.RuntimeState == "stopped" && result.HealthState != "ready" {
		return "stopped"
	}
	if result.RuntimeState == "running" && result.HealthState == "ready" {
		return "running"
	}
	return ""
}

func validMinecraftRemoteReconciliationLocalEvidence(evidence *MinecraftRemoteReconciliationLocalEvidence, profileID string, now time.Time) bool {
	if evidence == nil || evidence.ProfileID != profileID || evidence.RuntimeState != "stopped" ||
		(evidence.SystemdActiveState != "inactive" && evidence.SystemdActiveState != "failed") ||
		!evidence.CgroupVerified || evidence.JavaProcessInUnit || evidence.ObservedAt.IsZero() || now.IsZero() ||
		evidence.ObservedAt.After(now.Add(5*time.Second)) || now.Sub(evidence.ObservedAt) > minecraftRemoteReconciliationFreshness {
		return false
	}
	return true
}

func scanMinecraftPlacementForOwnerTx(ctx context.Context, tx *sql.Tx, ownerSubject, profileID string) (minecraftremote.Placement, error) {
	placement, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, ownerSubject, profileID), ownerSubject, profileID)
	if errors.Is(err, sql.ErrNoRows) {
		return minecraftremote.Placement{}, ErrMinecraftPlacementNotFound
	}
	if err != nil {
		return minecraftremote.Placement{}, ErrMinecraftPlacementUnavailable
	}
	return placement, nil
}

func promoteExpiredMinecraftRemoteStopTx(ctx context.Context, tx *sql.Tx, request MinecraftRemoteReconciliationEnqueueRequest,
	placement minecraftremote.Placement, now time.Time) error {
	if placement.Phase != minecraftremote.PhaseStoppingTarget || placement.PermitID == "" || placement.PermitExpiresAt == 0 ||
		placement.PermitExpiresAt > now.Unix() {
		return fmt.Errorf("stop permit is not expired for stopping placement: %w", ErrMinecraftRemoteJobConflict)
	}
	stopJob, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+
		` WHERE owner_subject=? AND profile_id=? AND placement_job_id=? AND runner_id=? AND kind='stop'`, request.OwnerSubject, request.ProfileID,
		placement.JobID, request.RunnerID))
	if err != nil || stopJob.Kind != MinecraftRemoteJobStop || stopJob.PlacementJobKind != minecraftremote.JobRemoteStop ||
		stopJob.StopPermit == nil || stopJob.StopPermit.PermitID != placement.PermitID ||
		stopJob.StopPermit.ExpiresAtUnix != placement.PermitExpiresAt || stopJob.StopPermit.JobID != placement.JobID ||
		stopJob.StopPermit.Epoch != placement.Epoch || stopJob.PlacementRevision != placement.Revision ||
		stopJob.WorkloadEpoch != placement.Epoch {
		return fmt.Errorf("stopping placement mismatch: kind=%t job-kind=%t permit=%t permit-id=%t permit-expiry=%t permit-workflow=%t permit-epoch=%t revision=%t epoch=%t: %w",
			stopJob.Kind == MinecraftRemoteJobStop, stopJob.PlacementJobKind == minecraftremote.JobRemoteStop, stopJob.StopPermit != nil,
			stopJob.StopPermit != nil && stopJob.StopPermit.PermitID == placement.PermitID,
			stopJob.StopPermit != nil && stopJob.StopPermit.ExpiresAtUnix == placement.PermitExpiresAt,
			stopJob.StopPermit != nil && stopJob.StopPermit.JobID == placement.JobID,
			stopJob.StopPermit != nil && stopJob.StopPermit.Epoch == placement.Epoch,
			stopJob.PlacementRevision == placement.Revision, stopJob.WorkloadEpoch == placement.Epoch, ErrMinecraftRemoteJobConflict)
	}
	if (stopJob.State == MinecraftRemoteJobLeased || stopJob.State == MinecraftRemoteJobRunning) && stopJob.LeaseExpiresAt.After(now) {
		return fmt.Errorf("stop job still has a live lease: %w", ErrMinecraftRemoteJobConflict)
	}
	if stopJob.State == MinecraftRemoteJobUncertain {
		return fmt.Errorf("stop job is already uncertain while placement is stopping: %w", ErrMinecraftRemoteJobConflict)
	}
	if stopJob.State != MinecraftRemoteJobQueued && stopJob.State != MinecraftRemoteJobLeased &&
		stopJob.State != MinecraftRemoteJobRunning && stopJob.State != MinecraftRemoteJobFailed {
		return fmt.Errorf("stop job state cannot be promoted: %w", ErrMinecraftRemoteJobConflict)
	}
	if stopJob.State == MinecraftRemoteJobFailed {
		if err := markMinecraftRemoteStopPlacementUncertainTx(ctx, tx, stopJob, now, request.RequestID, request.OwnerSubject); err != nil {
			return err
		}
		updated, updateErr := tx.ExecContext(ctx, `UPDATE minecraft_remote_jobs SET state='uncertain',phase='uncertain',result_code='uncertain',result_runtime_state='unknown',
			result_health_state='',result_backup_id='',result_backup_sha256='',result_backup_bytes=0,result_epoch=?,result_profile_id='',result_observed_at='',
			result_platform='',result_supported_java_major=0,result_available_memory_mib=0,result_available_disk_bytes=0,result_hearthside_version='',updated_at=?,finished_at=?
			WHERE job_id=? AND state='failed'`, stopJob.WorkloadEpoch, timestamp(now), timestamp(now), stopJob.JobID)
		if updateErr != nil {
			return errors.New("failed remote-stop job could not be fenced uncertain")
		}
		changed, updateErr := updated.RowsAffected()
		if updateErr != nil || changed != 1 {
			return ErrMinecraftRemoteJobConflict
		}
		return nil
	}
	if stopJob.State != MinecraftRemoteJobQueued && !stopJob.LeaseExpiresAt.IsZero() && stopJob.LeaseExpiresAt.After(now) {
		return ErrMinecraftRemoteJobConflict
	}
	return markMinecraftRemoteJobUncertainTx(ctx, tx, stopJob, now, "lease_expired", request.RequestID, request.OwnerSubject)
}

func rejectLiveMinecraftRemoteReconciliationOrStopJobTx(ctx context.Context, tx *sql.Tx,
	request MinecraftRemoteReconciliationEnqueueRequest, placement minecraftremote.Placement, now time.Time) error {
	stopJob, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+
		` WHERE owner_subject=? AND profile_id=? AND placement_job_id=? AND runner_id=? AND kind='stop'`, request.OwnerSubject, request.ProfileID,
		placement.JobID, request.RunnerID))
	if err != nil || stopJob.Kind != MinecraftRemoteJobStop || stopJob.PlacementJobKind != minecraftremote.JobRemoteStop ||
		stopJob.WorkloadEpoch != placement.Epoch || stopJob.StopPermit == nil {
		return fmt.Errorf("uncertain placement does not match a stop job: %w", ErrMinecraftRemoteJobConflict)
	}
	if (stopJob.State == MinecraftRemoteJobLeased || stopJob.State == MinecraftRemoteJobRunning) && stopJob.LeaseExpiresAt.After(now) {
		return fmt.Errorf("uncertain placement retains a live stop lease: %w", ErrMinecraftRemoteJobConflict)
	}
	var activeCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs WHERE owner_subject=? AND profile_id=? AND runner_id=? AND kind='status' AND
		placement_revision>0 AND workload_epoch=? AND placement_job_id=? AND placement_job_kind='remote-stop' AND placement_phase='uncertain' AND
		state IN ('queued','leased','running')`, request.OwnerSubject, request.ProfileID, request.RunnerID, placement.Epoch, placement.JobID).Scan(&activeCount); err != nil {
		return errors.New("active Minecraft reconciliation status jobs could not be checked")
	}
	if activeCount != 0 {
		return fmt.Errorf("uncertain placement already has an active status job: %w", ErrMinecraftRemoteJobConflict)
	}
	return nil
}

func persistMinecraftRemoteReconciliationPlacementTx(ctx context.Context, tx *sql.Tx, job MinecraftRemoteJob,
	current, next minecraftremote.Placement, action minecraftremote.PlacementAction, requestID string, now time.Time) error {
	encoded, err := json.Marshal(next)
	if err != nil {
		return ErrMinecraftPlacementUnavailable
	}
	updated, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?,updated_at=?
		WHERE owner_subject=? AND profile_id=? AND revision=? AND epoch=? AND phase=? AND active_location=? AND target_id=? AND placement_job_id=? AND placement_job_kind=?`,
		string(encoded), next.Revision, next.Epoch, next.Phase, next.ActiveLocation, next.TargetID, next.JobID, next.JobKind, timestamp(now),
		job.ownerSubject, job.ProfileID, current.Revision, current.Epoch, current.Phase, current.ActiveLocation, current.TargetID, current.JobID, current.JobKind)
	if err != nil {
		return ErrMinecraftPlacementConflict
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return ErrMinecraftPlacementConflict
	}
	workflowID, workflowKind, err := minecraftPlacementWorkflow(ctx, tx, MinecraftPlacementTransitionRequest{
		OwnerSubject: job.ownerSubject, ProfileID: job.ProfileID,
	}, current, next)
	if err != nil || workflowID != job.PlacementJobID || workflowKind != minecraftremote.JobRemoteStop {
		return ErrMinecraftPlacementConflict
	}
	placementJobID, err := newMinecraftPlacementJobID()
	if err != nil {
		return errors.New("Minecraft reconciliation placement record ID could not be generated")
	}
	resultKey := "remote-stop-reconcile-result-" + job.JobID
	resultDigest := digestMinecraftRemoteJobMaterial(fmt.Sprintf("remote-stop-reconcile-result:v1\x00%s\x00%s\x00%d\x00%s", job.JobID, next.ProfileID, next.Epoch, action))
	placementJob := MinecraftPlacementJob{
		ID: placementJobID, ProfileID: job.ProfileID, RequestID: requestID, Action: string(action), State: "succeeded",
		WorkflowID: workflowID, WorkflowKind: workflowKind, PlacementJobID: next.JobID, PlacementJobKind: next.JobKind,
		PriorWorkloadEpoch: current.Epoch, WorkloadEpoch: next.Epoch, ResultingRevision: next.Revision,
		ResultPlacement: next, CreatedAt: now, UpdatedAt: now, ownerSubject: job.ownerSubject, deviceID: job.deviceID,
		requestKey: resultKey, requestDigest: resultDigest, expectedRevision: current.Revision, expectedEpoch: current.Epoch,
		expectedJobID: current.JobID, expectedJobKind: current.JobKind,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, placementJob, current.Revision, current.Epoch, current.JobID,
		string(current.JobKind), resultDigest, resultKey); err != nil {
		return err
	}
	return nil
}
