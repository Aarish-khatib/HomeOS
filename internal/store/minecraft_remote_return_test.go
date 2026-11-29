package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestBeginMinecraftRemoteReturnPersistsSignedStopFenceAndReplays(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	current, request := prepareMinecraftRemoteReturnBegin(t, db, now)

	result, err := db.BeginMinecraftRemoteReturn(ctx, request, now)
	if err != nil || result.Replayed || result.RemoteJob.Kind != MinecraftRemoteJobStop ||
		result.RemoteJob.PlacementJobKind != minecraftremote.JobReturn || result.RemoteJob.StopPermit == nil {
		t.Fatalf("return begin result=%#v err=%v", result, err)
	}
	placement := result.PlacementJob.ResultPlacement
	if placement.Phase != minecraftremote.PhaseStoppingTarget || placement.JobKind != minecraftremote.JobReturn ||
		placement.ActiveLocation != minecraftremote.LocationRemote || placement.RuntimeState != minecraftremote.RuntimeUnknown ||
		placement.Epoch != current.Epoch+1 || placement.JobID != result.PlacementJob.WorkflowID ||
		placement.PermitID != request.VerifiedPermit.PermitID() ||
		placement.PermitExpiresAt != request.VerifiedPermit.Permit().ExpiresAtUnix ||
		result.RemoteJob.PlacementJobID != placement.JobID || result.RemoteJob.WorkloadEpoch != placement.Epoch ||
		result.RemoteJob.StopPermit.JobID != placement.JobID || result.RemoteJob.StopPermit.Epoch != placement.Epoch ||
		result.RemoteJob.StopPermitSignature != request.VerifiedPermit.Signature() {
		t.Fatalf("return stop authorization was not bound to the exact placement: placement=%#v job=%#v", placement, result.RemoteJob)
	}
	stored, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil || stored != placement {
		t.Fatalf("stored placement=%#v err=%v; want %#v", stored, err, placement)
	}
	storedJob, err := db.GetMinecraftRemoteJob(ctx, request.OwnerSubject, request.ProfileID, result.RemoteJob.JobID)
	if err != nil || storedJob.StopPermit == nil || *storedJob.StopPermit != *result.RemoteJob.StopPermit ||
		storedJob.StopPermitSignature != result.RemoteJob.StopPermitSignature {
		t.Fatalf("stored return stop job=%#v err=%v", storedJob, err)
	}
	var auditCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.return.begin'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("return begin audit count=%d err=%v; want one", auditCount, err)
	}

	retry := request
	retry.RequestID = "minecraft-return-begin-replay-0001"
	retry.Audit.RequestID = retry.RequestID
	retry.VerifiedPermit = nil
	replayed, err := db.BeginMinecraftRemoteReturn(ctx, retry, now.Add(minecraftremote.MaxRemoteStopPermitLifetime+time.Second))
	if err != nil || !replayed.Replayed || replayed.PlacementJob.ID != result.PlacementJob.ID ||
		replayed.RemoteJob.JobID != result.RemoteJob.JobID || replayed.RemoteJob.StopPermitSignature != result.RemoteJob.StopPermitSignature {
		t.Fatalf("idempotent return retry=%#v err=%v", replayed, err)
	}
	changed := retry
	changed.RequestDigest = placementRequestDigest("changed-return-request")
	if _, err := db.BeginMinecraftRemoteReturn(ctx, changed, now.Add(3*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) && !errors.Is(err, ErrMinecraftPlacementConflict) {
		t.Fatalf("changed return retry error=%v; want conflict", err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.return.begin'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("return retry audit count=%d err=%v; want one", auditCount, err)
	}
}

func TestBeginMinecraftRemoteReturnRejectsMissingPermitAndStaleHeartbeat(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	t.Run("missing permit", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		current, request := prepareMinecraftRemoteReturnBegin(t, db, now)
		request.VerifiedPermit = nil
		if _, err := db.BeginMinecraftRemoteReturn(ctx, request, now); !errors.Is(err, ErrMinecraftRemoteJobUnavailable) {
			t.Fatalf("missing permit error=%v; want unavailable", err)
		}
		placement, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
		if err != nil || placement != current {
			t.Fatalf("missing permit mutated placement=%#v err=%v", placement, err)
		}
		var jobs int
		if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs`).Scan(&jobs); err != nil || jobs != 0 {
			t.Fatalf("missing permit created jobs=%d err=%v", jobs, err)
		}
	})
	t.Run("stale heartbeat", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		current, request := prepareMinecraftRemoteReturnBegin(t, db, now)
		if _, err := db.BeginMinecraftRemoteReturn(ctx, request, now.Add(MinecraftRunnerHeartbeatFreshness+time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
			t.Fatalf("stale heartbeat error=%v; want conflict", err)
		}
		placement, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
		if err != nil || placement != current {
			t.Fatalf("stale heartbeat mutated placement=%#v err=%v", placement, err)
		}
	})
}

func TestCompleteMinecraftRemoteReturnStopCommitsStagingFenceAndReplays(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	_, beginRequest := prepareMinecraftRemoteReturnBegin(t, db, now)
	begin, err := db.BeginMinecraftRemoteReturn(ctx, beginRequest, now)
	if err != nil {
		t.Fatalf("begin return workflow: %v", err)
	}
	leaseID := strings.Repeat("f", 32)
	leaseExpiry := now.Add(MinecraftRemoteJobLeaseLifetime)
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_remote_jobs SET state='leased',phase='claimed',attempt_count=1,lease_id=?,lease_expires_at=?,updated_at=?
		WHERE job_id=? AND state='queued'`, leaseID, timestamp(leaseExpiry), timestamp(now), begin.RemoteJob.JobID); err != nil {
		t.Fatalf("prepare return runner lease: %v", err)
	}
	runningAt := now.Add(time.Second)
	if _, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
		Proof: runnerProof("runner-east", strings.Repeat("6", 32), runningAt), JobID: begin.RemoteJob.JobID,
		LeaseID: leaseID, State: MinecraftRemoteJobRunning, Phase: MinecraftRemoteJobPhaseStopping, Progress: 0,
	}, runningAt); err != nil {
		t.Fatalf("start return stop job: %v", err)
	}
	result := MinecraftRemoteJobResult{Code: "stopped", RuntimeState: "stopped", ProfileID: "survival-world",
		WorkloadEpoch: begin.RemoteJob.WorkloadEpoch}
	request := MinecraftRemoteStopCompletionRequest{Proof: runnerProof("runner-east", strings.Repeat("1", 32), now.Add(2*time.Second)),
		JobID: begin.RemoteJob.JobID, LeaseID: leaseID, Result: result}
	completed, err := db.CompleteMinecraftRemoteReturnStop(ctx, request, now.Add(2*time.Second))
	if err != nil || completed.Replayed || completed.RemoteJob.State != MinecraftRemoteJobSucceeded ||
		completed.RemoteJob.Result != result || completed.PlacementJob.Action != string(minecraftremote.ActionTargetStopped) ||
		completed.PlacementJob.State != "succeeded" || completed.PlacementJob.WorkflowID != begin.PlacementJob.WorkflowID {
		t.Fatalf("return stop completion=%#v err=%v", completed, err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil || placement.Phase != minecraftremote.PhaseStagingReturn || placement.JobKind != minecraftremote.JobReturn ||
		placement.ActiveLocation != minecraftremote.LocationRemote || placement.RuntimeState != minecraftremote.RuntimeStopped ||
		placement.Epoch != begin.RemoteJob.WorkloadEpoch || placement.JobID != begin.PlacementJob.WorkflowID ||
		placement.PermitID != "" || placement.PermitExpiresAt != 0 {
		t.Fatalf("return completion placement=%#v err=%v", placement, err)
	}
	retry := request
	retry.Proof = runnerProof("runner-east", strings.Repeat("2", 32), now.Add(3*time.Second))
	replayed, err := db.CompleteMinecraftRemoteReturnStop(ctx, retry, now.Add(3*time.Second))
	if err != nil || !replayed.Replayed || replayed.PlacementJob.ID != completed.PlacementJob.ID || replayed.RemoteJob.JobID != completed.RemoteJob.JobID {
		t.Fatalf("return completion retry=%#v err=%v", replayed, err)
	}
	var auditCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.return.stop-complete'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("return stop completion audit count=%d err=%v; want one", auditCount, err)
	}
}

func TestCompleteMinecraftRemoteReturnStopRejectsWrongRunnerAndResult(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	tests := []struct {
		name   string
		mutate func(*MinecraftRemoteStopCompletionRequest)
	}{
		{name: "wrong runner", mutate: func(request *MinecraftRemoteStopCompletionRequest) { request.Proof.RunnerID = "runner-west" }},
		{name: "wrong profile", mutate: func(request *MinecraftRemoteStopCompletionRequest) { request.Result.ProfileID = "other-world" }},
		{name: "wrong epoch", mutate: func(request *MinecraftRemoteStopCompletionRequest) { request.Result.WorkloadEpoch++ }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db := openWorkerTestStore(t)
			defer db.Close()
			_, beginRequest := prepareMinecraftRemoteReturnBegin(t, db, now)
			begin, err := db.BeginMinecraftRemoteReturn(ctx, beginRequest, now)
			if err != nil {
				t.Fatal(err)
			}
			leaseID := strings.Repeat("f", 32)
			leaseExpiry := now.Add(MinecraftRemoteJobLeaseLifetime)
			if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_remote_jobs SET state='leased',phase='claimed',attempt_count=1,lease_id=?,lease_expires_at=?,updated_at=?
				WHERE job_id=? AND state='queued'`, leaseID, timestamp(leaseExpiry), timestamp(now), begin.RemoteJob.JobID); err != nil {
				t.Fatal(err)
			}
			runningAt := now.Add(time.Second)
			if _, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
				Proof: runnerProof("runner-east", strings.Repeat("6", 32), runningAt), JobID: begin.RemoteJob.JobID,
				LeaseID: leaseID, State: MinecraftRemoteJobRunning, Phase: MinecraftRemoteJobPhaseStopping, Progress: 0,
			}, runningAt); err != nil {
				t.Fatal(err)
			}
			request := MinecraftRemoteStopCompletionRequest{Proof: runnerProof("runner-east", strings.Repeat("3", 32), now.Add(2*time.Second)),
				JobID: begin.RemoteJob.JobID, LeaseID: leaseID, Result: MinecraftRemoteJobResult{Code: "stopped", RuntimeState: "stopped",
					ProfileID: "survival-world", WorkloadEpoch: begin.RemoteJob.WorkloadEpoch}}
			test.mutate(&request)
			if _, err := db.CompleteMinecraftRemoteReturnStop(ctx, request, now.Add(2*time.Second)); err == nil {
				t.Fatal("invalid return stop result was accepted")
			}
			placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
			job, jobErr := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", begin.RemoteJob.JobID)
			if err != nil || jobErr != nil || placement.Phase != minecraftremote.PhaseStoppingTarget || job.State != MinecraftRemoteJobRunning {
				t.Fatalf("rejected result mutated return fence: placement=%#v job=%#v errs=%v/%v", placement, job, err, jobErr)
			}
		})
	}
}

func prepareMinecraftRemoteReturnBegin(t *testing.T, db *Store, now time.Time) (minecraftremote.Placement, MinecraftRemoteReturnBeginRequest) {
	t.Helper()
	ctx := context.Background()
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", false)
	local, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	current := minecraftremote.Placement{OwnerID: local.OwnerID, ProfileID: local.ProfileID,
		ActiveLocation: minecraftremote.LocationRemote, TargetID: "runner-east", RuntimeState: minecraftremote.RuntimeRunning,
		Phase: minecraftremote.PhaseIdle, Epoch: 4, Revision: 7}
	if err := minecraftremote.ValidatePlacement(current); err != nil {
		t.Fatalf("remote placement fixture invalid: %v", err)
	}
	storePlacementForRemoteJobTest(t, db, current)
	heartbeat := MinecraftRunnerHeartbeatUpdate{RunnerVersion: "1.0.0", Platform: "linux-amd64", HearthsideVersion: "2.1.0",
		Capabilities: []string{"preflight", "status", MinecraftRunnerStopCapability}, ProfileID: current.ProfileID,
		RuntimeState: "running", HealthState: "ready", WorkloadEpoch: current.Epoch, ObservedAt: now}
	if err := db.RecordMinecraftRunnerHeartbeat(ctx, runnerProof("runner-east", strings.Repeat("d", 32), now), heartbeat, now); err != nil {
		t.Fatalf("record return target heartbeat: %v", err)
	}
	workflowID := strings.Repeat("e", 32)
	_, _, verified := signTestRemoteStopPermit(t, now, current.OwnerID, current.TargetID,
		current.ProfileID, workflowID, current.Epoch+1)
	requestID := "minecraft-return-begin-request-0001"
	request := MinecraftRemoteReturnBeginRequest{
		OwnerSubject: "owner-one", DeviceID: "owner-device", RunnerID: current.TargetID, ProfileID: current.ProfileID,
		RequestID: requestID, RequestKey: "minecraft-return-begin-idempotency-0001", RequestDigest: placementRequestDigest("return-begin"),
		ExpectedRevision: current.Revision, ExpectedEpoch: current.Epoch, LocalStopped: true, VerifiedPermit: &verified,
		Audit: AuditEvent{RequestID: requestID, ActorSubject: "owner-one", DeviceID: "owner-device",
			Action: "minecraft.placement.return.begin", Target: current.ProfileID, Result: "success"},
	}
	return current, request
}
