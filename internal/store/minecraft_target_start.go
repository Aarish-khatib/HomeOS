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

// MinecraftTargetStartAuthorizationRequest atomically advances placement and
// queues the matching signed start-selected runner job. The placement fence,
// permit, job, idempotency record, and audit rows commit or roll back together.
type MinecraftTargetStartAuthorizationRequest struct {
	Transition MinecraftPlacementTransitionRequest
	RemoteJob  MinecraftRemoteJobEnqueueRequest
}

// MinecraftTargetStartAuthorizationResult returns the saved placement
// transition and runner job without exposing either permit to the owner API.
type MinecraftTargetStartAuthorizationResult struct {
	PlacementJob MinecraftPlacementJob
	RemoteJob    MinecraftRemoteJob
	Replayed     bool
}

// AuthorizeMinecraftTargetStart commits one target-start authorization and its
// runner job in a single SQLite transaction. Callers must first synchronize
// the durable local-start gate, verify fresh local stopped evidence, and
// complete exact local mapping cleanup. This method independently validates
// actor, placement, permit and job bindings before persisting them.
func (s *Store) AuthorizeMinecraftTargetStart(ctx context.Context, request MinecraftTargetStartAuthorizationRequest, now time.Time) (MinecraftTargetStartAuthorizationResult, error) {
	transition, remoteRequest := request.Transition, request.RemoteJob
	if now.IsZero() || !validMinecraftPlacementTransitionRequest(transition) ||
		(transition.Action != minecraftremote.ActionAuthorizeTargetStart && transition.Action != minecraftremote.ActionBeginRemoteStart) ||
		!validMinecraftRemoteJobEnqueueRequest(remoteRequest) || remoteRequest.Kind != MinecraftRemoteJobStartSelected ||
		transition.OwnerSubject != remoteRequest.OwnerSubject || transition.DeviceID != remoteRequest.DeviceID ||
		transition.ProfileID != remoteRequest.ProfileID || transition.RequestID != remoteRequest.RequestID ||
		transition.RequestKey != remoteRequest.RequestKey || transition.RequestDigest != remoteRequest.RequestDigest ||
		transition.Action != minecraftremote.ActionAuthorizeTargetStart && transition.Action != minecraftremote.ActionBeginRemoteStart {
		return MinecraftTargetStartAuthorizationResult{}, ErrMinecraftPlacementUnavailable
	}
	if transition.Evidence.Permit == nil || remoteRequest.VerifiedPermit == nil ||
		*transition.Evidence.Permit != *remoteRequest.VerifiedPermit ||
		!transition.Evidence.Permit.SignatureMatches(remoteRequest.PermitSignature) ||
		transition.Evidence.Permit.PermitID() != remoteRequest.Permit.PermitID ||
		transition.Evidence.Permit.JobID() != remoteRequest.Permit.JobID ||
		transition.Evidence.Permit.Epoch() != remoteRequest.Permit.Epoch {
		return MinecraftTargetStartAuthorizationResult{}, ErrMinecraftPlacementUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftTargetStartAuthorizationResult{}, errors.New("Minecraft target-start authorization transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_nonces WHERE expires_at<=?`, timestamp(now)); err != nil {
		return MinecraftTargetStartAuthorizationResult{}, errors.New("expired Minecraft runner nonces could not be pruned")
	}
	if err := requireMinecraftPlacementActor(ctx, tx, transition.OwnerSubject, transition.DeviceID, now); err != nil {
		return MinecraftTargetStartAuthorizationResult{}, err
	}
	var runnerOwner, runnerState string
	if err := tx.QueryRowContext(ctx, `SELECT owner_subject,state FROM homeos_minecraft_runners WHERE runner_id=?`, remoteRequest.RunnerID).Scan(&runnerOwner, &runnerState); err != nil ||
		runnerOwner != transition.OwnerSubject || runnerState != "active" {
		return MinecraftTargetStartAuthorizationResult{}, ErrMinecraftRunnerUnavailable
	}
	placementJob, placementReplay, err := findMinecraftPlacementIdempotency(ctx, tx, transition.OwnerSubject, transition.ProfileID,
		transition.RequestKey, transition.RequestDigest, transition.DeviceID, string(transition.Action), transition.ExpectedRevision,
		transition.ExpectedEpoch, transition.ExpectedJobID, string(transition.ExpectedJobKind))
	if err != nil {
		return MinecraftTargetStartAuthorizationResult{}, err
	}
	remoteJob, remoteReplay, err := findMinecraftRemoteJobIdempotency(ctx, tx, remoteRequest.OwnerSubject, remoteRequest.ProfileID,
		remoteRequest.RequestKey, remoteRequest.RequestDigest, remoteRequest)
	if err != nil {
		return MinecraftTargetStartAuthorizationResult{}, err
	}
	if placementReplay || remoteReplay {
		if !placementReplay || !remoteReplay || !validMinecraftTargetStartAuthorizationReplay(placementJob, remoteJob, transition, remoteRequest) {
			return MinecraftTargetStartAuthorizationResult{}, ErrMinecraftPlacementConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftTargetStartAuthorizationResult{}, errors.New("Minecraft target-start authorization replay transaction could not commit")
		}
		return MinecraftTargetStartAuthorizationResult{PlacementJob: placementJob, RemoteJob: remoteJob, Replayed: true}, nil
	}
	current, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, transition.OwnerSubject, transition.ProfileID), transition.OwnerSubject, transition.ProfileID)
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftTargetStartAuthorizationResult{}, ErrMinecraftPlacementNotFound
	}
	if err != nil {
		return MinecraftTargetStartAuthorizationResult{}, errors.New("stored Minecraft placement is invalid")
	}
	if current.Revision != transition.ExpectedRevision || current.Epoch != transition.ExpectedEpoch ||
		current.JobID != transition.ExpectedJobID || current.JobKind != transition.ExpectedJobKind ||
		current.OwnerID != transition.Evidence.OwnerID || current.ProfileID != transition.ProfileID ||
		current.TargetID != remoteRequest.RunnerID || current.TargetProfileID != remoteRequest.Permit.TargetProfileID {
		return MinecraftTargetStartAuthorizationResult{}, ErrMinecraftPlacementConflict
	}
	if err := requireMinecraftPlacementTarget(ctx, tx, transition.OwnerSubject, current.TargetID); err != nil {
		return MinecraftTargetStartAuthorizationResult{}, err
	}
	evidence := transition.Evidence
	evidence.Now = now
	next, err := minecraftremote.AdvancePlacement(current, transition.Action, evidence)
	if err != nil || minecraftremote.ValidatePlacement(next) != nil {
		return MinecraftTargetStartAuthorizationResult{}, fmt.Errorf("Minecraft target-start placement transition rejected: %w", ErrMinecraftPlacementConflict)
	}
	if next.TargetProfileID == "" || next.TargetProfileID != remoteRequest.Permit.TargetProfileID ||
		next.TargetID != remoteRequest.RunnerID || next.JobID != remoteRequest.Permit.JobID ||
		remoteRequest.PlacementRevision != next.Revision || remoteRequest.WorkloadEpoch != next.Epoch ||
		remoteRequest.PlacementJobID != next.JobID || remoteRequest.PlacementJobKind != next.JobKind ||
		remoteRequest.PlacementPhase != next.Phase || remoteRequest.Permit != evidence.Permit.Permit() ||
		remoteRequest.PermitSignature == "" || remoteRequest.VerifiedPermit == nil ||
		!remoteRequest.VerifiedPermit.Matches(next.OwnerID, next.ProfileID, next.TargetID, minecraftremote.LocationRemote,
			next.JobID, next.Epoch, next.TargetProfileID) {
		return MinecraftTargetStartAuthorizationResult{}, ErrMinecraftPlacementConflict
	}
	placementJSON, err := json.Marshal(next)
	if err != nil {
		return MinecraftTargetStartAuthorizationResult{}, errors.New("authorized Minecraft placement could not be encoded")
	}
	updated, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?,updated_at=?
		WHERE owner_subject=? AND profile_id=? AND revision=? AND epoch=? AND phase=? AND active_location=? AND target_id=? AND placement_job_id=? AND placement_job_kind=?`,
		string(placementJSON), next.Revision, next.Epoch, next.Phase, next.ActiveLocation, next.TargetID, next.JobID, next.JobKind, timestamp(now),
		transition.OwnerSubject, transition.ProfileID, current.Revision, current.Epoch, current.Phase, current.ActiveLocation,
		current.TargetID, current.JobID, current.JobKind)
	if err != nil {
		return MinecraftTargetStartAuthorizationResult{}, fmt.Errorf("Minecraft target-start placement compare-and-swap failed: %w", ErrMinecraftPlacementConflict)
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftTargetStartAuthorizationResult{}, ErrMinecraftPlacementConflict
	}
	if err := validateMinecraftRemoteJobPlacement(ctx, tx, remoteRequest, now, true); err != nil {
		return MinecraftTargetStartAuthorizationResult{}, err
	}
	workflowID, workflowKind, err := minecraftPlacementWorkflow(ctx, tx, transition, current, next)
	if err != nil || workflowID != next.JobID || workflowKind != next.JobKind {
		return MinecraftTargetStartAuthorizationResult{}, ErrMinecraftPlacementConflict
	}
	placementRecordID, err := newMinecraftPlacementJobID()
	if err != nil {
		return MinecraftTargetStartAuthorizationResult{}, errors.New("Minecraft target-start placement record ID could not be generated")
	}
	placementJob = MinecraftPlacementJob{
		ID: placementRecordID, ProfileID: transition.ProfileID, RequestID: transition.RequestID,
		Action: string(transition.Action), State: "active", WorkflowID: workflowID, WorkflowKind: workflowKind,
		PlacementJobID: next.JobID, PlacementJobKind: next.JobKind, PriorWorkloadEpoch: current.Epoch,
		WorkloadEpoch: next.Epoch, ResultingRevision: next.Revision, ResultPlacement: next,
		CreatedAt: now, UpdatedAt: now, ownerSubject: transition.OwnerSubject, deviceID: transition.DeviceID,
		requestKey: transition.RequestKey, requestDigest: transition.RequestDigest,
		expectedRevision: transition.ExpectedRevision, expectedEpoch: transition.ExpectedEpoch,
		expectedJobID: transition.ExpectedJobID, expectedJobKind: transition.ExpectedJobKind,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, placementJob, current.Revision, current.Epoch,
		current.JobID, string(current.JobKind), transition.RequestDigest, transition.RequestKey); err != nil {
		return MinecraftTargetStartAuthorizationResult{}, err
	}
	remoteJobID, err := newMinecraftRemoteJobID()
	if err != nil {
		return MinecraftTargetStartAuthorizationResult{}, errors.New("Minecraft target-start runner job ID could not be generated")
	}
	remoteJob = MinecraftRemoteJob{
		JobID: remoteJobID, RunnerID: remoteRequest.RunnerID, ProfileID: remoteRequest.ProfileID,
		Kind: MinecraftRemoteJobStartSelected, State: MinecraftRemoteJobQueued, Phase: MinecraftRemoteJobPhaseQueued,
		PlacementRevision: next.Revision, WorkloadEpoch: next.Epoch, PlacementJobID: next.JobID,
		PlacementJobKind: next.JobKind, PlacementPhase: next.Phase,
		Permit: &remoteRequest.Permit, PermitSignature: remoteRequest.PermitSignature,
		CreatedAt: now, UpdatedAt: now, ownerSubject: remoteRequest.OwnerSubject, deviceID: remoteRequest.DeviceID,
		requestID: remoteRequest.RequestID, requestKey: remoteRequest.RequestKey, requestDigest: remoteRequest.RequestDigest,
	}
	if err := insertMinecraftRemoteJob(ctx, tx, remoteJob); err != nil {
		return MinecraftTargetStartAuthorizationResult{}, err
	}
	if err := insertAuditTx(ctx, tx, transitionAuditForTargetStart(transition)); err != nil {
		return MinecraftTargetStartAuthorizationResult{}, errors.New("Minecraft target-start placement audit could not be recorded")
	}
	if err := insertAuditTx(ctx, tx, remoteRequest.Audit); err != nil {
		return MinecraftTargetStartAuthorizationResult{}, errors.New("Minecraft target-start runner job audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftTargetStartAuthorizationResult{}, errors.New("Minecraft target-start authorization transaction could not commit")
	}
	return MinecraftTargetStartAuthorizationResult{PlacementJob: placementJob, RemoteJob: remoteJob}, nil
}

func transitionAuditForTargetStart(request MinecraftPlacementTransitionRequest) AuditEvent {
	return AuditEvent{RequestID: request.RequestID, ActorSubject: request.OwnerSubject, DeviceID: request.DeviceID,
		Action: "minecraft.placement.transition", Target: request.ProfileID, Result: "success"}
}

func validMinecraftTargetStartAuthorizationReplay(placementJob MinecraftPlacementJob, remoteJob MinecraftRemoteJob,
	transition MinecraftPlacementTransitionRequest, request MinecraftRemoteJobEnqueueRequest) bool {
	result := placementJob.ResultPlacement
	return placementJob.Action == string(transition.Action) && placementJob.State == "active" &&
		placementJob.ProfileID == transition.ProfileID && placementJob.RequestID == transition.RequestID &&
		placementJob.expectedRevision == transition.ExpectedRevision && placementJob.expectedEpoch == transition.ExpectedEpoch &&
		placementJob.expectedJobID == transition.ExpectedJobID && placementJob.expectedJobKind == transition.ExpectedJobKind &&
		result.ProfileID == transition.ProfileID && result.OwnerID == transition.Evidence.OwnerID &&
		result.TargetID == request.RunnerID && result.TargetProfileID == request.Permit.TargetProfileID &&
		result.Phase == minecraftremote.PhaseTargetStartAuthorized && result.PendingLocation == minecraftremote.LocationRemote &&
		result.ActiveLocation == minecraftremote.LocationRemote && result.RuntimeState == minecraftremote.RuntimeStopped &&
		result.PermitID == request.Permit.PermitID && result.PermitExpiresAt == request.Permit.ExpiresAtUnix &&
		result.JobID == request.Permit.JobID && result.JobKind == request.PlacementJobKind &&
		result.Revision == request.PlacementRevision && result.Epoch == request.WorkloadEpoch &&
		remoteJob.Kind == MinecraftRemoteJobStartSelected && remoteJob.State == MinecraftRemoteJobQueued &&
		remoteJob.RunnerID == request.RunnerID && remoteJob.ProfileID == request.ProfileID &&
		remoteJob.PlacementRevision == request.PlacementRevision && remoteJob.WorkloadEpoch == request.WorkloadEpoch &&
		remoteJob.PlacementJobID == request.PlacementJobID && remoteJob.PlacementJobKind == request.PlacementJobKind &&
		remoteJob.PlacementPhase == request.PlacementPhase && remoteJob.Permit != nil && *remoteJob.Permit == request.Permit &&
		remoteJob.PermitSignature == request.PermitSignature && remoteJob.requestDigest == request.RequestDigest
}
