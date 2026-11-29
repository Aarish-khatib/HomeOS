package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

// MinecraftRemoteStopBeginRequest starts one owner-confirmed stop on a paired
// runner. VerifiedPermit must have been created by verifying the HomeOS
// signature over the exact next placement workflow and epoch.
type MinecraftRemoteStopBeginRequest struct {
	OwnerSubject     string
	DeviceID         string
	RunnerID         string
	ProfileID        string
	RequestID        string
	RequestKey       string
	RequestDigest    string
	ExpectedRevision uint64
	ExpectedEpoch    uint64
	VerifiedPermit   *minecraftremote.VerifiedRemoteStopPermit
	Audit            AuditEvent
}

// MinecraftRemoteStopBeginResult contains the immutable placement transition
// and its single queued runner job. Both records are committed together.
type MinecraftRemoteStopBeginResult struct {
	PlacementJob MinecraftPlacementJob
	RemoteJob    MinecraftRemoteJob
	Replayed     bool
}

// BeginMinecraftRemoteStop advances the durable placement fence, inserts its
// immutable transition record and queues one signed stop job in one SQLite
// transaction. A retry returns the original pair of records even if the
// original permit has since expired.
func (s *Store) BeginMinecraftRemoteStop(ctx context.Context, request MinecraftRemoteStopBeginRequest, now time.Time) (MinecraftRemoteStopBeginResult, error) {
	if now.IsZero() || !validMinecraftRemoteStopBeginRequest(request) {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft remote-stop transaction could not start")
	}
	defer tx.Rollback()
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, request.DeviceID, now); err != nil {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobUnavailable
	}
	if transition, replay, err := findMinecraftPlacementIdempotency(ctx, tx, request.OwnerSubject, request.ProfileID,
		request.RequestKey, request.RequestDigest, request.DeviceID, string(minecraftremote.ActionBeginRemoteStop),
		request.ExpectedRevision, request.ExpectedEpoch, "", ""); err != nil {
		return MinecraftRemoteStopBeginResult{}, err
	} else if replay {
		remoteJob, err := scanMinecraftRemoteJob(tx.QueryRowContext(ctx, minecraftRemoteJobSelect+
			` WHERE owner_subject=? AND profile_id=? AND request_key=?`, request.OwnerSubject, request.ProfileID, request.RequestKey))
		if err != nil || remoteJob.requestDigest != request.RequestDigest || remoteJob.RunnerID != request.RunnerID ||
			remoteJob.Kind != MinecraftRemoteJobStop || remoteJob.StopPermit == nil ||
			remoteJob.PlacementRevision != transition.ResultingRevision || remoteJob.WorkloadEpoch != transition.WorkloadEpoch ||
			transition.ResultPlacement.PermitID != remoteJob.StopPermit.PermitID ||
			transition.ResultPlacement.PermitExpiresAt != remoteJob.StopPermit.ExpiresAtUnix ||
			remoteJob.PlacementJobID != transition.PlacementJobID || remoteJob.PlacementJobKind != minecraftremote.JobRemoteStop ||
			remoteJob.PlacementPhase != minecraftremote.PhaseStoppingTarget {
			return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
		}
		if request.VerifiedPermit != nil && (request.VerifiedPermit.Permit() != *remoteJob.StopPermit ||
			!request.VerifiedPermit.SignatureMatches(remoteJob.StopPermitSignature)) {
			return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft remote-stop replay transaction could not commit")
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
		current.ActiveLocation != minecraftremote.LocationRemote || current.PendingLocation != "" || current.RuntimeState != minecraftremote.RuntimeRunning ||
		current.TargetID != request.RunnerID || current.JobID != "" || current.JobKind != "" {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobConflict
	}
	heartbeat, err := readMinecraftRunnerHeartbeat(ctx, tx, request.OwnerSubject, request.RunnerID, true)
	if err != nil || heartbeat.LastHeartbeatAt == nil || heartbeat.LastObservedAt == nil || heartbeat.LastReportedProfileID != request.ProfileID ||
		heartbeat.LastReportedRuntimeState != string(minecraftremote.RuntimeRunning) || heartbeat.LastReportedWorkloadEpoch != current.Epoch ||
		!hasMinecraftRunnerCapability(heartbeat.Capabilities, MinecraftRunnerStopCapability) {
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
		verified.JobID(), current.Epoch+1) {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobUnavailable
	}
	permit := verified.Permit()
	if !verified.SignatureMatches(verified.Signature()) || permit.JobID == "" || permit.Epoch != current.Epoch+1 {
		return MinecraftRemoteStopBeginResult{}, ErrMinecraftRemoteJobUnavailable
	}
	evidence := minecraftremote.PlacementEvidence{
		OwnerID: current.OwnerID, ProfileID: current.ProfileID, TargetID: current.TargetID, Epoch: current.Epoch,
		JobID: permit.JobID, OwnerConfirmed: true, LocalStopped: true, StopPermit: verified, Now: now,
	}
	next, err := minecraftremote.AdvancePlacement(current, minecraftremote.ActionBeginRemoteStop, evidence)
	if err != nil || minecraftremote.ValidatePlacement(next) != nil || next.JobID != permit.JobID || next.Epoch != permit.Epoch ||
		next.JobKind != minecraftremote.JobRemoteStop || next.Phase != minecraftremote.PhaseStoppingTarget ||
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
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft remote-stop placement record ID could not be generated")
	}
	placementJob := MinecraftPlacementJob{
		ID: placementRecordID, ProfileID: request.ProfileID, RequestID: request.RequestID, Action: string(minecraftremote.ActionBeginRemoteStop),
		State: "active", WorkflowID: next.JobID, WorkflowKind: minecraftremote.JobRemoteStop, PlacementJobID: next.JobID,
		PlacementJobKind: minecraftremote.JobRemoteStop, PriorWorkloadEpoch: current.Epoch, WorkloadEpoch: next.Epoch,
		ResultingRevision: next.Revision, ResultPlacement: next, CreatedAt: now, UpdatedAt: now,
		ownerSubject: request.OwnerSubject, deviceID: request.DeviceID, requestKey: request.RequestKey, requestDigest: request.RequestDigest,
		expectedRevision: request.ExpectedRevision, expectedEpoch: request.ExpectedEpoch,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, placementJob, request.ExpectedRevision, request.ExpectedEpoch, "", "", request.RequestDigest, request.RequestKey); err != nil {
		return MinecraftRemoteStopBeginResult{}, err
	}
	remoteJobID, err := newMinecraftRemoteJobID()
	if err != nil {
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft remote-stop job ID could not be generated")
	}
	remoteJob := MinecraftRemoteJob{
		JobID: remoteJobID, RunnerID: request.RunnerID, ProfileID: request.ProfileID, Kind: MinecraftRemoteJobStop,
		State: MinecraftRemoteJobQueued, Phase: MinecraftRemoteJobPhaseQueued, Progress: 0, AttemptCount: 0,
		PlacementRevision: next.Revision, WorkloadEpoch: next.Epoch, PlacementJobID: next.JobID,
		PlacementJobKind: minecraftremote.JobRemoteStop, PlacementPhase: minecraftremote.PhaseStoppingTarget,
		StopPermit: &permit, StopPermitSignature: verified.Signature(), Result: MinecraftRemoteJobResult{}, CreatedAt: now, UpdatedAt: now,
		ownerSubject: request.OwnerSubject, deviceID: request.DeviceID, requestID: request.RequestID,
		requestKey: request.RequestKey, requestDigest: request.RequestDigest,
	}
	if err := insertMinecraftRemoteJob(ctx, tx, remoteJob); err != nil {
		return MinecraftRemoteStopBeginResult{}, err
	}
	if err := insertAuditTx(ctx, tx, request.Audit); err != nil {
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft remote-stop audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftRemoteStopBeginResult{}, errors.New("Minecraft remote-stop transaction could not commit")
	}
	return MinecraftRemoteStopBeginResult{PlacementJob: placementJob, RemoteJob: remoteJob}, nil
}

func validMinecraftRemoteStopBeginRequest(request MinecraftRemoteStopBeginRequest) bool {
	return validWorkerOwner(request.OwnerSubject) && validRecoveryDeviceID(request.DeviceID) && validMinecraftRunnerID(request.RunnerID) &&
		request.RunnerID != "local" && minecraftPlacementProfilePattern.MatchString(request.ProfileID) &&
		validWorkerText(request.RequestID, 128) && validDataRetentionRequestKey(request.RequestKey) && validWorkerCodeHash(request.RequestDigest) &&
		request.ExpectedRevision > 0 && request.ExpectedEpoch > 0 && request.Audit.RequestID == request.RequestID &&
		request.Audit.ActorSubject == request.OwnerSubject && request.Audit.DeviceID == request.DeviceID &&
		request.Audit.Action == "minecraft.placement.remote-stop.begin" && request.Audit.Target == request.ProfileID && request.Audit.Result == "success"
}

func hasMinecraftRunnerCapability(capabilities []string, expected string) bool {
	for _, capability := range capabilities {
		if capability == expected {
			return true
		}
	}
	return false
}
