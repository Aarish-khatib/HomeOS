package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

// MinecraftRemoteReturnBeginRequest starts an owner-confirmed return workflow.
// LocalStopped is a typed observation supplied by the API after it verifies a
// fresh Hearthside status response for the selected local profile.
type MinecraftRemoteReturnBeginRequest struct {
	OwnerSubject     string
	DeviceID         string
	RunnerID         string
	ProfileID        string
	RequestID        string
	RequestKey       string
	RequestDigest    string
	ExpectedRevision uint64
	ExpectedEpoch    uint64
	LocalStopped     bool
	VerifiedPermit   *minecraftremote.VerifiedRemoteStopPermit
	Audit            AuditEvent
}

// BeginMinecraftRemoteReturn atomically fences the selected remote placement,
// records the immutable transition, queues exactly one permit-bound stop job,
// and records the audited owner request. It does not export or move world data.
func (s *Store) BeginMinecraftRemoteReturn(ctx context.Context, request MinecraftRemoteReturnBeginRequest, now time.Time) (MinecraftRemoteStopBeginResult, error) {
	if now.IsZero() || !validMinecraftRemoteReturnBeginRequest(request) {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft return transaction could not start")
	}
	defer tx.Rollback()
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobUnavailable
	}
	if transition, replay, err := findMinecraftPlacementIdempotency(ctx, tx, request.OwnerSubject, request.ProfileID,
		request.RequestKey, request.RequestDigest, request.DeviceID, string(minecraftremote.ActionBeginReturn),
		request.ExpectedRevision, request.ExpectedEpoch, "", ""); err != nil {
		return MinecraftRemoteStopBeginResult{}, err
	} else if replay {
		remoteJob, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+
			` WHERE owner_subject=? AND profile_id=? AND request_key=?`, request.OwnerSubject, request.ProfileID, request.RequestKey))
		if err != nil || remoteJob.requestDigest != request.RequestDigest || remoteJob.RunnerID != request.RunnerID ||
			remoteJob.Kind != MinecraftRemoteJobStop || remoteJob.StopPermit == nil || remoteJob.StopPermitSignature == "" ||
			remoteJob.PlacementRevision != transition.ResultingRevision || remoteJob.WorkloadEpoch != transition.WorkloadEpoch ||
			remoteJob.PlacementJobID != transition.PlacementJobID || remoteJob.PlacementJobKind != minecraftremote.JobReturn ||
			remoteJob.PlacementPhase != minecraftremote.PhaseStoppingTarget || transition.ResultPlacement.JobKind != minecraftremote.JobReturn {
			return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
		}
		if request.VerifiedPermit != nil && (request.VerifiedPermit.Permit() != *remoteJob.StopPermit ||
			!request.VerifiedPermit.SignatureMatches(remoteJob.StopPermitSignature)) {
			return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft return replay transaction could not commit")
		}
		return MinecraftRemoteStopBeginResult{PlacementJob: transition, RemoteJob: remoteJob, Replayed: true}, nil
	}
	if err := requireMinecraftPlacementTarget(ctx, tx, request.OwnerSubject, request.RunnerID); err != nil {
		return MinecraftRemoteStopBeginResult{}, err
	}
	current, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, request.OwnerSubject, request.ProfileID), request.OwnerSubject, request.ProfileID)
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftPlacementNotFound
	}
	if err != nil {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobUnavailable
	}
	if current.Revision != request.ExpectedRevision || current.Epoch != request.ExpectedEpoch || current.Phase != minecraftremote.PhaseIdle ||
		current.ActiveLocation != minecraftremote.LocationRemote || current.PendingLocation != "" ||
		current.RuntimeState != minecraftremote.RuntimeRunning && current.RuntimeState != minecraftremote.RuntimeStopped ||
		current.TargetID != request.RunnerID || current.JobID != "" || current.JobKind != "" {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
	}
	heartbeat, err := readMinecraftRunnerHeartbeat(ctx, tx, request.OwnerSubject, request.RunnerID, true)
	if err != nil || heartbeat.LastHeartbeatAt == nil || heartbeat.LastObservedAt == nil ||
		heartbeat.LastReportedProfileID != request.ProfileID || heartbeat.LastReportedRuntimeState != string(current.RuntimeState) ||
		heartbeat.LastReportedWorkloadEpoch != current.Epoch || !hasMinecraftRunnerCapability(heartbeat.Capabilities, MinecraftRunnerStopCapability) {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
	}
	if receiptAge := now.Sub(*heartbeat.LastHeartbeatAt); receiptAge < 0 || receiptAge > MinecraftRunnerHeartbeatFreshness {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
	}
	if observedAge := now.Sub(*heartbeat.LastObservedAt); observedAge < -5*time.Second || observedAge > MinecraftRunnerHeartbeatFreshness {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
	}
	verified := request.VerifiedPermit
	if verified == nil || !verified.ValidAt(now) || !verified.Matches(current.OwnerID, current.TargetID, current.ProfileID,
		verified.JobID(), current.Epoch+1) || !verified.SignatureMatches(verified.Signature()) {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobUnavailable
	}
	workflowID := verified.JobID()
	permit := verified.Permit()
	evidence := minecraftremote.PlacementEvidence{
		OwnerID: current.OwnerID, ProfileID: current.ProfileID, TargetID: current.TargetID, Epoch: current.Epoch,
		JobID: workflowID, OwnerConfirmed: true, LocalStopped: request.LocalStopped, StopPermit: verified, Now: now,
	}
	next, err := minecraftremote.AdvancePlacement(current, minecraftremote.ActionBeginReturn, evidence)
	if err != nil || minecraftremote.ValidatePlacement(next) != nil || next.JobID != workflowID || next.Epoch != current.Epoch+1 ||
		next.JobKind != minecraftremote.JobReturn || next.Phase != minecraftremote.PhaseStoppingTarget ||
		next.ActiveLocation != minecraftremote.LocationRemote || next.RuntimeState != minecraftremote.RuntimeUnknown ||
		next.PermitID != permit.PermitID || next.PermitExpiresAt != permit.ExpiresAtUnix {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
	}
	placementJSON, err := json.Marshal(next)
	if err != nil {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftPlacementUnavailable
	}
	updated, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?,updated_at=?
		WHERE owner_subject=? AND profile_id=? AND revision=? AND epoch=? AND phase=? AND active_location=? AND target_id=? AND placement_job_id=? AND placement_job_kind=?`,
		string(placementJSON), next.Revision, next.Epoch, next.Phase, next.ActiveLocation, next.TargetID, next.JobID, next.JobKind, timestamp(now),
		request.OwnerSubject, request.ProfileID, current.Revision, current.Epoch, current.Phase, current.ActiveLocation, current.TargetID, current.JobID, current.JobKind)
	if err != nil {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftPlacementConflict
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftPlacementConflict
	}
	placementRecordID, err := newMinecraftPlacementJobID()
	if err != nil {
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft return placement record ID could not be generated")
	}
	placementJob := MinecraftPlacementJob{
		ID: placementRecordID, ProfileID: request.ProfileID, RequestID: request.RequestID, Action: string(minecraftremote.ActionBeginReturn),
		State: "active", WorkflowID: workflowID, WorkflowKind: minecraftremote.JobReturn, PlacementJobID: workflowID,
		PlacementJobKind: minecraftremote.JobReturn, PriorWorkloadEpoch: current.Epoch, WorkloadEpoch: next.Epoch,
		ResultingRevision: next.Revision, ResultPlacement: next, CreatedAt: now, UpdatedAt: now,
		ownerSubject: request.OwnerSubject, deviceID: request.DeviceID, requestKey: request.RequestKey, requestDigest: request.RequestDigest,
		expectedRevision: request.ExpectedRevision, expectedEpoch: request.ExpectedEpoch,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, placementJob, request.ExpectedRevision, request.ExpectedEpoch, "", "", request.RequestDigest, request.RequestKey); err != nil {
		return MinecraftRemoteStopBeginResult{}, err
	}
	remoteJobID, err := newMinecraftRemoteJobID()
	if err != nil {
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft return stop job ID could not be generated")
	}
	remoteJob := MinecraftRemoteJob{
		JobID: remoteJobID, RunnerID: request.RunnerID, ProfileID: request.ProfileID, Kind: MinecraftRemoteJobStop,
		State: MinecraftRemoteJobQueued, Phase: MinecraftRemoteJobPhaseQueued, Progress: 0,
		PlacementRevision: next.Revision, WorkloadEpoch: next.Epoch, PlacementJobID: workflowID,
		PlacementJobKind: minecraftremote.JobReturn, PlacementPhase: minecraftremote.PhaseStoppingTarget,
		StopPermit: &permit, StopPermitSignature: verified.Signature(),
		Result: MinecraftRemoteJobResult{}, CreatedAt: now, UpdatedAt: now,
		ownerSubject: request.OwnerSubject, deviceID: request.DeviceID, requestID: request.RequestID,
		requestKey: request.RequestKey, requestDigest: request.RequestDigest,
	}
	if err := insertMinecraftRemoteJob(ctx, tx, remoteJob); err != nil {
		return MinecraftRemoteStopBeginResult{}, err
	}
	if err := insertAuditTx(ctx, tx, request.Audit); err != nil {
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft return audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft return transaction could not commit")
	}
	return MinecraftRemoteStopBeginResult{PlacementJob: placementJob, RemoteJob: remoteJob}, nil
}

func validMinecraftRemoteReturnBeginRequest(request MinecraftRemoteReturnBeginRequest) bool {
	return validWorkerOwner(request.OwnerSubject) && validRecoveryDeviceID(request.DeviceID) && validMinecraftRunnerID(request.RunnerID) &&
		request.RunnerID != "local" && minecraftPlacementProfilePattern.MatchString(request.ProfileID) &&
		validWorkerText(request.RequestID, 128) && validDataRetentionRequestKey(request.RequestKey) && validWorkerCodeHash(request.RequestDigest) &&
		request.ExpectedRevision > 0 && request.ExpectedEpoch > 0 && request.ExpectedEpoch < ^uint64(0) && request.LocalStopped &&
		request.Audit.RequestID == request.RequestID && request.Audit.ActorSubject == request.OwnerSubject && request.Audit.DeviceID == request.DeviceID &&
		request.Audit.Action == "minecraft.placement.return.begin" && request.Audit.Target == request.ProfileID && request.Audit.Result == "success"
}
