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

// CompleteMinecraftRemoteReturnStop consumes the signed runner nonce and
// advances only the bound return workflow after a successful stop result.
// The API must separately verify fresh local Hearthside stopped evidence.
func (s *Store) CompleteMinecraftRemoteReturnStop(ctx context.Context, request MinecraftRemoteStopCompletionRequest, now time.Time) (MinecraftRemoteStopCompletionResult, error) {
	if now.IsZero() || !validMinecraftRemoteStopCompletionRequest(request) {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft return stop transaction could not start")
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
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft return stop job record is invalid")
	}
	if job.Kind != MinecraftRemoteJobStop || job.PlacementJobKind != minecraftremote.JobReturn || job.StopPermit == nil ||
		job.StopPermit.TargetID != job.RunnerID || job.StopPermit.ProfileID != job.ProfileID ||
		job.StopPermit.JobID != job.PlacementJobID || job.StopPermit.Epoch != job.WorkloadEpoch {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	if request.Result.ProfileID != job.ProfileID || request.Result.WorkloadEpoch != job.WorkloadEpoch ||
		!validMinecraftRemoteJobResult(MinecraftRemoteJobStop, job.ProfileID, MinecraftRemoteJobSucceeded, request.Result) {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	key := minecraftRemoteStopResultRequestKey(job.JobID)
	digest, err := minecraftRemoteStopResultDigest(request)
	if err != nil {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobUnavailable
	}
	if job.State == MinecraftRemoteJobSucceeded {
		return s.replayMinecraftRemoteReturnStop(ctx, tx, request, job, key, digest)
	}
	if job.State != MinecraftRemoteJobRunning || job.LeaseID != request.LeaseID || !job.LeaseExpiresAt.After(now) ||
		job.Result != (MinecraftRemoteJobResult{}) {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobNoLease
	}
	if err := validateStoredMinecraftRemoteJobPlacement(ctx, tx, job); err != nil {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("stored return stop placement validation failed: %w", ErrMinecraftRemoteJobConflict)
	}
	current, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, job.ownerSubject, job.ProfileID), job.ownerSubject, job.ProfileID)
	if err != nil || current.TargetID != job.RunnerID || current.JobID != job.PlacementJobID || current.JobKind != minecraftremote.JobReturn ||
		current.Revision != job.PlacementRevision || current.Epoch != job.WorkloadEpoch || current.Phase != minecraftremote.PhaseStoppingTarget ||
		current.ActiveLocation != minecraftremote.LocationRemote || current.RuntimeState != minecraftremote.RuntimeUnknown ||
		current.PermitID != job.StopPermit.PermitID || current.PermitExpiresAt != job.StopPermit.ExpiresAtUnix {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("durable placement does not match the active return stop permit: %w", ErrMinecraftRemoteJobConflict)
	}
	evidence := minecraftremote.PlacementEvidence{
		OwnerID: current.OwnerID, ProfileID: current.ProfileID, TargetID: current.TargetID,
		JobID: current.JobID, Epoch: current.Epoch, RemoteStopped: true, LocalStopped: true, Now: now,
	}
	next, err := minecraftremote.AdvancePlacement(current, minecraftremote.ActionTargetStopped, evidence)
	if err != nil || minecraftremote.ValidatePlacement(next) != nil || next.Phase != minecraftremote.PhaseStagingReturn ||
		next.ActiveLocation != minecraftremote.LocationRemote || next.RuntimeState != minecraftremote.RuntimeStopped ||
		next.TargetID != job.RunnerID || next.JobID != current.JobID || next.JobKind != minecraftremote.JobReturn ||
		next.PermitID != "" || next.PermitExpiresAt != 0 {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("return stop transition did not produce staging-return: transition=%v validation=%v: %w", err, minecraftremote.ValidatePlacement(next), ErrMinecraftRemoteJobConflict)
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
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("return placement compare-and-swap failed: %w", ErrMinecraftPlacementConflict)
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("return placement compare-and-swap affected %d rows: %w", changed, ErrMinecraftPlacementConflict)
	}
	workflowID, workflowKind, err := minecraftPlacementWorkflow(ctx, tx, MinecraftPlacementTransitionRequest{
		OwnerSubject: job.ownerSubject, ProfileID: job.ProfileID,
	}, current, next)
	if err != nil || workflowID != job.PlacementJobID || workflowKind != minecraftremote.JobReturn {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("return placement workflow binding mismatch id=%q kind=%q err=%v: %w", workflowID, workflowKind, err, ErrMinecraftPlacementConflict)
	}
	placementRecordID, err := newMinecraftPlacementJobID()
	if err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft return completion record ID could not be generated")
	}
	placementJob := MinecraftPlacementJob{
		ID: placementRecordID, ProfileID: job.ProfileID, RequestID: request.Proof.RequestID,
		Action: string(minecraftremote.ActionTargetStopped), State: "succeeded", WorkflowID: workflowID, WorkflowKind: workflowKind,
		PlacementJobID: next.JobID, PlacementJobKind: next.JobKind, PriorWorkloadEpoch: current.Epoch,
		WorkloadEpoch: next.Epoch, ResultingRevision: next.Revision, ResultPlacement: next,
		CreatedAt: now, UpdatedAt: now, ownerSubject: job.ownerSubject, deviceID: job.deviceID,
		requestKey: key, requestDigest: digest, expectedRevision: current.Revision, expectedEpoch: current.Epoch,
		expectedJobID: current.JobID, expectedJobKind: current.JobKind,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, placementJob, current.Revision, current.Epoch,
		current.JobID, string(current.JobKind), digest, key); err != nil {
		return MinecraftRemoteStopCompletionResult{}, fmt.Errorf("return placement result could not be stored: %w", err)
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
		Action: "minecraft.placement.return.stop-complete", Target: job.ProfileID, Result: "success",
	}); err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft return stop audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft return stop transaction could not commit")
	}
	return MinecraftRemoteStopCompletionResult{PlacementJob: placementJob, RemoteJob: job}, nil
}

func (s *Store) replayMinecraftRemoteReturnStop(ctx context.Context, tx *sql.Tx, request MinecraftRemoteStopCompletionRequest,
	job MinecraftRemoteJob, requestKey, requestDigest string) (MinecraftRemoteStopCompletionResult, error) {
	if job.Result != request.Result || job.FinishedAt == nil {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	placementJob, replay, err := findMinecraftPlacementIdempotency(ctx, tx, job.ownerSubject, job.ProfileID,
		requestKey, requestDigest, job.deviceID, string(minecraftremote.ActionTargetStopped),
		job.PlacementRevision, job.WorkloadEpoch, job.PlacementJobID, string(minecraftremote.JobReturn))
	if err != nil || !replay || placementJob.State != "succeeded" || placementJob.WorkflowID != job.PlacementJobID ||
		placementJob.WorkflowKind != minecraftremote.JobReturn || placementJob.ResultPlacement.ActiveLocation != minecraftremote.LocationRemote ||
		placementJob.ResultPlacement.RuntimeState != minecraftremote.RuntimeStopped || placementJob.ResultPlacement.Phase != minecraftremote.PhaseStagingReturn ||
		placementJob.ResultPlacement.TargetID != job.RunnerID || placementJob.ResultPlacement.JobID != job.PlacementJobID ||
		placementJob.ResultPlacement.JobKind != minecraftremote.JobReturn || placementJob.ResultPlacement.Epoch != job.WorkloadEpoch ||
		placementJob.ResultPlacement.PermitID != "" || placementJob.ResultPlacement.PermitExpiresAt != 0 ||
		request.Result.ProfileID != job.ProfileID || request.Result.WorkloadEpoch != job.WorkloadEpoch {
		return MinecraftRemoteStopCompletionResult{}, ErrMinecraftRemoteJobConflict
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteStopCompletionResult{}, errors.New("Minecraft return stop replay transaction could not commit")
	}
	return MinecraftRemoteStopCompletionResult{PlacementJob: placementJob, RemoteJob: job, Replayed: true}, nil
}
