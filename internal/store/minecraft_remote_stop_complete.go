package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

// MinecraftRemoteStopCompletionRequest contains the already-authenticated
// runner proof metadata, the exact active lease, and the bounded stop result.
// The API verifies the Ed25519 request signature before invoking the store.
type MinecraftRemoteStopCompletionRequest struct {
	Proof   MinecraftRunnerNodeProof
	JobID   string
	LeaseID string
	Result  MinecraftRemoteJobResult
}

// MinecraftRemoteStopCompletionResult returns the immutable placement
// completion and terminal remote job from the same committed transaction.
type MinecraftRemoteStopCompletionResult struct {
	PlacementJob MinecraftPlacementJob
	RemoteJob    MinecraftRemoteJob
	Replayed     bool
}

// CompleteMinecraftRemoteStop consumes the signed runner nonce, accepts only
// the exact leased stop result, releases the durable stopping fence, records
// the immutable placement transition, and marks the runner job successful in
// one SQLite transaction. It never changes a failed or ambiguous stop into a
// stopped placement.
func (s *Store) CompleteMinecraftRemoteStop(ctx context.Context, request MinecraftRemoteStopCompletionRequest, now time.Time) (MinecraftRemoteStopCompletionResult, error) {
	if now.IsZero() || !validMinecraftRemoteStopCompletionRequest(request) {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft remote-stop completion transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_nonces WHERE expires_at<=?`, timestamp(now)); err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("expired Minecraft runner nonces could not be pruned")
	}
	if err := acceptMinecraftRunnerNonceTxAllowPaused(ctx, tx, "", request.Proof.RunnerID,
		request.Proof.RequestID, request.Proof.SignedAt, now, true); err != nil {
		return MinecraftRemoteStopCompletionResult{}, err
	}
	job, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+` WHERE job_id=? AND runner_id=?`, request.JobID, request.Proof.RunnerID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobNotFound
	}
	if err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft remote-stop job record is invalid")
	}
	if job.Kind != MinecraftRemoteJobStop || job.PlacementJobKind != minecraftremote.JobRemoteStop || job.StopPermit == nil ||
		job.StopPermit.TargetID != job.RunnerID || job.StopPermit.ProfileID != job.ProfileID ||
		job.StopPermit.JobID != job.PlacementJobID || job.StopPermit.Epoch != job.WorkloadEpoch {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	key := minecraftRemoteStopResultRequestKey(job.JobID)
	digest, err := minecraftRemoteStopResultDigest(request)
	if err != nil {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobUnavailable
	}
	if job.State == MinecraftRemoteJobSucceeded {
		return s.replayMinecraftRemoteStopCompletion(ctx, tx, request, job, key, digest)
	}
	if job.State != MinecraftRemoteJobRunning || job.LeaseID != request.LeaseID || !job.LeaseExpiresAt.After(now) || job.Result != (MinecraftRemoteJobResult{}) {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobNoLease
	}
	if !validRemoteJobUpdateTransition(job, MinecraftRemoteJobUpdateRequest{
		Proof: request.Proof, JobID: request.JobID, LeaseID: request.LeaseID,
		State: MinecraftRemoteJobSucceeded, Phase: MinecraftRemoteJobPhaseCompleted, Progress: 100, Result: request.Result,
	}, now) {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	if err := validateStoredMinecraftRemoteJobPlacement(ctx, tx, job); err != nil {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	current, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, job.ownerSubject, job.ProfileID), job.ownerSubject, job.ProfileID)
	if err != nil || current.TargetID != job.RunnerID || current.JobID != job.PlacementJobID || current.JobKind != minecraftremote.JobRemoteStop ||
		current.Revision != job.PlacementRevision || current.Epoch != job.WorkloadEpoch || current.Phase != minecraftremote.PhaseStoppingTarget ||
		current.ActiveLocation != minecraftremote.LocationRemote || current.RuntimeState != minecraftremote.RuntimeUnknown ||
		current.PermitID != job.StopPermit.PermitID || current.PermitExpiresAt != job.StopPermit.ExpiresAtUnix {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	evidence := minecraftremote.PlacementEvidence{
		OwnerID: current.OwnerID, ProfileID: current.ProfileID, TargetID: current.TargetID,
		JobID: current.JobID, Epoch: current.Epoch, RemoteStopped: true, LocalStopped: true, Now: now,
	}
	next, err := minecraftremote.AdvancePlacement(current, minecraftremote.ActionRemoteStopped, evidence)
	if err != nil || minecraftremote.ValidatePlacement(next) != nil || next.Phase != minecraftremote.PhaseIdle ||
		next.ActiveLocation != minecraftremote.LocationRemote || next.RuntimeState != minecraftremote.RuntimeStopped ||
		next.TargetID != job.RunnerID || next.JobID != "" || next.JobKind != "" || next.PermitID != "" || next.PermitExpiresAt != 0 {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	placementJSON, err := json.Marshal(next)
	if err != nil {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftPlacementUnavailable
	}
	updated, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?,updated_at=?
		WHERE owner_subject=? AND profile_id=? AND revision=? AND epoch=? AND phase=? AND active_location=? AND target_id=? AND placement_job_id=? AND placement_job_kind=?`,
		string(placementJSON), next.Revision, next.Epoch, next.Phase, next.ActiveLocation, next.TargetID, next.JobID, next.JobKind, timestamp(now),
		job.ownerSubject, job.ProfileID, current.Revision, current.Epoch, current.Phase, current.ActiveLocation, current.TargetID, current.JobID, current.JobKind)
	if err != nil {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("remote-stop placement compare-and-swap failed: %w", ErrMinecraftPlacementConflict)
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("remote-stop placement compare-and-swap affected %d rows: %w", changed, ErrMinecraftPlacementConflict)
	}
	workflowID, workflowKind, err := minecraftPlacementWorkflow(ctx, tx, MinecraftPlacementTransitionRequest{
		OwnerSubject: job.ownerSubject, ProfileID: job.ProfileID,
	}, current, next)
	if err != nil || workflowID != job.PlacementJobID || workflowKind != minecraftremote.JobRemoteStop {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("remote-stop workflow binding mismatch id=%q kind=%q err=%v: %w", workflowID, workflowKind, err, ErrMinecraftPlacementConflict)
	}
	placementRecordID, err := newMinecraftPlacementJobID()
	if err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft remote-stop completion record ID could not be generated")
	}
	placementJob := MinecraftPlacementJob{
		ID: placementRecordID, ProfileID: job.ProfileID, RequestID: request.Proof.RequestID,
		Action: string(minecraftremote.ActionRemoteStopped), State: "succeeded", WorkflowID: workflowID, WorkflowKind: workflowKind,
		PlacementJobID: next.JobID, PlacementJobKind: next.JobKind, PriorWorkloadEpoch: current.Epoch,
		WorkloadEpoch: next.Epoch, ResultingRevision: next.Revision, ResultPlacement: next,
		CreatedAt: now, UpdatedAt: now, ownerSubject: job.ownerSubject, deviceID: job.deviceID,
		requestKey: key, requestDigest: digest, expectedRevision: current.Revision, expectedEpoch: current.Epoch,
		expectedJobID: current.JobID, expectedJobKind: current.JobKind,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, placementJob, current.Revision, current.Epoch,
		current.JobID, string(current.JobKind), digest, key); err != nil {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("remote-stop placement result could not be stored: %w", err)
	}
	expectedState, expectedLease := job.State, job.LeaseID
	job.State, job.Phase, job.Progress, job.Result = MinecraftRemoteJobSucceeded,
		MinecraftRemoteJobPhaseCompleted, 100, request.Result
	job.LeaseID, job.LeaseExpiresAt, job.leaseExpiresAtText = "", time.Time{}, ""
	job.UpdatedAt, job.FinishedAt = now, &now
	if err := persistMinecraftRemoteJobTx(ctx, tx, job, string(expectedState), expectedLease); err != nil {
		return MinecraftRemoteStopCompletionResult{}, err
	}
	if err := insertAuditTx(ctx, tx, AuditEvent{
		RequestID: request.Proof.RequestID, ActorSubject: job.ownerSubject, DeviceID: job.deviceID,
		Action: "minecraft.placement.remote-stop.complete", Target: job.ProfileID, Result: "success",
	}); err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft remote-stop completion audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft remote-stop completion transaction could not commit")
	}
	return MinecraftRemoteStopCompletionResult{PlacementJob: placementJob, RemoteJob: job}, nil
}

func validMinecraftRemoteStopCompletionRequest(request MinecraftRemoteStopCompletionRequest) bool {
	return validMinecraftRunnerNodeProof(request.Proof) && validMinecraftRemoteJobID(request.JobID) && validMinecraftRemoteJobID(request.LeaseID) &&
		request.Result.Code == "stopped" && request.Result.RuntimeState == "stopped" &&
		minecraftPlacementProfilePattern.MatchString(request.Result.ProfileID) && request.Result.WorkloadEpoch > 0 &&
		request.Result.ObservedAt.IsZero() && request.Result.HealthState == "" && request.Result.BackupID == "" &&
		request.Result.BackupSHA256 == "" && request.Result.BackupBytes == 0 && request.Result.Platform == "" &&
		request.Result.SupportedJavaMajor == 0 && request.Result.AvailableMemoryMiB == 0 &&
		request.Result.AvailableDiskBytes == 0 && request.Result.HearthsideVersion == ""
}

func minecraftRemoteStopResultRequestKey(jobID string) string {
	return "remote-stop-result-" + jobID
}

func minecraftRemoteStopResultDigest(request MinecraftRemoteStopCompletionRequest) (string, error) {
	canonical, err := json.Marshal(struct {
		JobID   string                   `json:"jobId"`
		LeaseID string                   `json:"leaseId"`
		Result  MinecraftRemoteJobResult `json:"result"`
	}{JobID: request.JobID, LeaseID: request.LeaseID, Result: request.Result})
	if err != nil {
		return "", fmt.Errorf("encode Minecraft remote-stop result: %w", err)
	}
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:]), nil
}

func (s *Store) replayMinecraftRemoteStopCompletion(ctx context.Context, tx *sql.Tx, request MinecraftRemoteStopCompletionRequest,
	job MinecraftRemoteJob, requestKey, requestDigest string) (MinecraftRemoteStopCompletionResult, error) {
	if job.Result != request.Result || job.FinishedAt == nil {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	placementJob, replay, err := findMinecraftPlacementIdempotency(ctx, tx, job.ownerSubject, job.ProfileID,
		requestKey, requestDigest, job.deviceID, string(minecraftremote.ActionRemoteStopped),
		job.PlacementRevision, job.WorkloadEpoch, job.PlacementJobID, string(minecraftremote.JobRemoteStop))
	if err != nil || !replay || placementJob.State != "succeeded" || placementJob.WorkflowID != job.PlacementJobID ||
		placementJob.WorkflowKind != minecraftremote.JobRemoteStop || placementJob.ResultPlacement.ActiveLocation != minecraftremote.LocationRemote ||
		placementJob.ResultPlacement.RuntimeState != minecraftremote.RuntimeStopped || placementJob.ResultPlacement.Phase != minecraftremote.PhaseIdle ||
		placementJob.ResultPlacement.TargetID != job.RunnerID || placementJob.ResultPlacement.Epoch != job.WorkloadEpoch ||
		request.Result.ProfileID != job.ProfileID || request.Result.WorkloadEpoch != job.WorkloadEpoch {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft remote-stop completion replay transaction could not commit")
	}
	return MinecraftRemoteStopCompletionResult{PlacementJob: placementJob, RemoteJob: job, Replayed: true}, nil
}
