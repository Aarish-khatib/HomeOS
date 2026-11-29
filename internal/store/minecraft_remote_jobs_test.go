package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestMinecraftRemoteJobEnqueueIdempotencyOwnerScopeAndAuditRollback(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", false)

	request := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "status",
		"remote-job-request-0000000001", "remote-job-idempotency-key-0001", "status-body-v1")
	job, replay, err := db.EnqueueMinecraftRemoteJob(ctx, request, now)
	if err != nil || replay || job.State != MinecraftRemoteJobQueued || job.Kind != MinecraftRemoteJobStatus || job.AttemptCount != 0 {
		t.Fatalf("enqueue replay=%v job=%#v err=%v", replay, job, err)
	}
	var auditCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.runner.job.enqueue'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("enqueue audit count=%d err=%v; want one", auditCount, err)
	}

	retry := request
	retry.RequestID = "remote-job-retry-0000000000001"
	retry.Audit.RequestID = retry.RequestID
	retried, replay, err := db.EnqueueMinecraftRemoteJob(ctx, retry, now.Add(time.Second))
	if err != nil || !replay || retried.JobID != job.JobID || retried.requestID != request.RequestID {
		t.Fatalf("idempotent replay=%v result=%#v err=%v", replay, retried, err)
	}
	changed := retry
	changed.RequestDigest = placementRequestDigest("different-status-body")
	if _, _, err := db.EnqueueMinecraftRemoteJob(ctx, changed, now.Add(2*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("changed digest retry error=%v; want conflict", err)
	}
	if _, err := db.GetMinecraftRemoteJob(ctx, "owner-two", "survival-world", job.JobID); !errors.Is(err, ErrMinecraftRemoteJobNotFound) {
		t.Fatalf("cross-owner job lookup error=%v; want not found", err)
	}
	if jobs, listErr := db.ListMinecraftRemoteJobs(ctx, "owner-two", "survival-world", 10); listErr != nil || len(jobs) != 0 {
		t.Fatalf("cross-owner list leaked jobs=%#v err=%v", jobs, listErr)
	}

	rollback := request
	rollback.RequestID = "remote-job-rollback-00000000001"
	rollback.RequestKey = "remote-job-rollback-idem-key-01"
	rollback.RequestDigest = placementRequestDigest("rollback-status-body")
	rollback.Audit.RequestID = rollback.RequestID
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_minecraft_remote_job_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.runner.job.enqueue' BEGIN SELECT RAISE(ABORT,'blocked'); END;`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.EnqueueMinecraftRemoteJob(ctx, rollback, now.Add(3*time.Second)); err == nil {
		t.Fatal("enqueue committed despite audit insertion failure")
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_minecraft_remote_job_audit`); err != nil {
		t.Fatal(err)
	}
	var jobsAfterRollback int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs`).Scan(&jobsAfterRollback); err != nil || jobsAfterRollback != 1 {
		t.Fatalf("job count after audit rollback=%d err=%v; want 1", jobsAfterRollback, err)
	}
}

func TestMinecraftRemoteJobLeaseReplayRunningFenceExpiryAndReclaim(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", false)

	statusRequest := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "status",
		"remote-job-status-req-00000001", "remote-job-status-idem-key-0001", "status-request-v1")
	statusJob, _, err := db.EnqueueMinecraftRemoteJob(ctx, statusRequest, now)
	if err != nil {
		t.Fatal(err)
	}
	preflightRequest := remoteJobEnqueueRequest(now.Add(time.Second), "owner-one", "runner-east", "survival-world", "preflight",
		"remote-job-preflight-req-00001", "remote-job-preflight-idem-0001", "preflight-request-v1")
	preflightJob, _, err := db.EnqueueMinecraftRemoteJob(ctx, preflightRequest, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}

	lease, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000001", now), now)
	if err != nil || !found || lease.JobID != statusJob.JobID || lease.State != MinecraftRemoteJobLeased || lease.AttemptCount != 1 {
		t.Fatalf("claim found=%v lease=%#v err=%v", found, lease, err)
	}
	retry, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000002", now.Add(time.Second)), now.Add(time.Second))
	if err != nil || !found || retry.JobID != lease.JobID || retry.LeaseID != lease.LeaseID {
		t.Fatalf("claim retry found=%v lease=%#v err=%v", found, retry, err)
	}

	runningRequest := MinecraftRemoteJobUpdateRequest{Proof: runnerProof("runner-east", "00000000000000000000000000000003", now.Add(2*time.Second)),
		JobID: lease.JobID, LeaseID: lease.LeaseID, State: MinecraftRemoteJobRunning, Phase: MinecraftRemoteJobPhaseChecking, Progress: 0}
	running, err := db.UpdateMinecraftRemoteJob(ctx, runningRequest, now.Add(2*time.Second))
	if err != nil || running.State != MinecraftRemoteJobRunning {
		t.Fatalf("running update job=%#v err=%v", running, err)
	}
	if _, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000004", now.Add(3*time.Second)), now.Add(3*time.Second)); err != nil || found {
		t.Fatalf("running work was redelivered found=%v err=%v", found, err)
	}

	completedAt := now.Add(4 * time.Second)
	result := MinecraftRemoteJobResult{Code: "ok", ProfileID: "survival-world", ObservedAt: completedAt,
		RuntimeState: "stopped", HealthState: "ready", WorkloadEpoch: lease.WorkloadEpoch}
	completed, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
		Proof: runnerProof("runner-east", "00000000000000000000000000000005", completedAt), JobID: lease.JobID, LeaseID: lease.LeaseID,
		State: MinecraftRemoteJobSucceeded, Phase: MinecraftRemoteJobPhaseCompleted, Progress: 100, Result: result,
	}, completedAt)
	if err != nil || completed.State != MinecraftRemoteJobSucceeded || completed.Result.ObservedAt != completedAt {
		t.Fatalf("successful status job=%#v err=%v", completed, err)
	}
	if _, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
		Proof: runnerProof("runner-east", "00000000000000000000000000000006", completedAt.Add(time.Second)), JobID: lease.JobID, LeaseID: lease.LeaseID,
		State: MinecraftRemoteJobFailed, Phase: MinecraftRemoteJobPhaseFailed, Progress: 100,
		Result: MinecraftRemoteJobResult{Code: "unavailable"},
	}, completedAt.Add(time.Second)); !errors.Is(err, ErrMinecraftRemoteJobNoLease) {
		t.Fatalf("terminal result mutation error=%v; want no lease", err)
	}

	lease2, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000007", now.Add(5*time.Second)), now.Add(5*time.Second))
	if err != nil || !found || lease2.JobID != preflightJob.JobID {
		t.Fatalf("second queued job found=%v lease=%#v err=%v", found, lease2, err)
	}
	reclaimedAt := lease2.LeaseExpiresAt.Add(time.Second)
	lease3, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000008", reclaimedAt), reclaimedAt)
	if err != nil || !found || lease3.JobID != lease2.JobID || lease3.LeaseID == lease2.LeaseID || lease3.AttemptCount != 2 {
		t.Fatalf("expired lease reclaim found=%v lease=%#v previous=%#v err=%v", found, lease3, lease2, err)
	}

	running2At := reclaimedAt.Add(time.Second)
	running2, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
		Proof: runnerProof("runner-east", "00000000000000000000000000000009", running2At), JobID: lease3.JobID, LeaseID: lease3.LeaseID,
		State: MinecraftRemoteJobRunning, Phase: MinecraftRemoteJobPhaseChecking, Progress: 0,
	}, running2At)
	if err != nil || running2.State != MinecraftRemoteJobRunning {
		t.Fatalf("preflight running update job=%#v err=%v", running2, err)
	}
	expiredAt := running2.LeaseExpiresAt.Add(time.Second)
	if _, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "0000000000000000000000000000000a", expiredAt), expiredAt); err != nil || found {
		t.Fatalf("expired running work was reclaimed found=%v err=%v", found, err)
	}
	uncertain, err := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", preflightJob.JobID)
	if err != nil || uncertain.State != MinecraftRemoteJobUncertain || uncertain.Result.Code != "lease_expired" || uncertain.LeaseID != "" {
		t.Fatalf("expired running job=%#v err=%v", uncertain, err)
	}
	if _, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
		Proof: runnerProof("runner-east", "0000000000000000000000000000000b", expiredAt.Add(time.Second)), JobID: lease3.JobID, LeaseID: lease3.LeaseID,
		State: MinecraftRemoteJobSucceeded, Phase: MinecraftRemoteJobPhaseCompleted, Progress: 100,
		Result: MinecraftRemoteJobResult{Code: "ok", ProfileID: "survival-world", ObservedAt: expiredAt.Add(time.Second), Platform: "linux-amd64", SupportedJavaMajor: 21,
			AvailableMemoryMiB: 2048, AvailableDiskBytes: 1 << 30, HearthsideVersion: "1.2.3"},
	}, expiredAt.Add(time.Second)); !errors.Is(err, ErrMinecraftRemoteJobNoLease) {
		t.Fatalf("expired running lease update error=%v; want no lease", err)
	}
}

func TestMinecraftRemoteJobCancelsStaleLiveLeaseWithExactCAS(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", false)
	request := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "status",
		"remote-stale-live-lease-request-01", "remote-stale-live-lease-idem-key-1", "stale-live-lease")
	job, _, err := db.EnqueueMinecraftRemoteJob(ctx, request, now)
	if err != nil {
		t.Fatal(err)
	}
	leaseAt := now.Add(time.Second)
	lease, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000041", leaseAt), leaseAt)
	if err != nil || !found || lease.JobID != job.JobID || lease.State != MinecraftRemoteJobLeased {
		t.Fatalf("initial lease found=%v job=%#v err=%v", found, lease, err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	placement.Revision++
	placement.Epoch++
	storePlacementForRemoteJobTest(t, db, placement)

	pollAt := now.Add(2 * time.Second)
	if _, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000042", pollAt), pollAt); err != nil || found {
		t.Fatalf("stale lease retry found=%v err=%v; want no delivery", found, err)
	}
	stored, err := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", job.JobID)
	if err != nil || stored.State != MinecraftRemoteJobCancelled || stored.LeaseID != "" || stored.Result.Code != "cancelled" {
		t.Fatalf("stale live lease state=%#v err=%v; want committed cancellation", stored, err)
	}
}

func TestMinecraftRemoteJobStaleQueueBatchCommitsAndAdvances(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", false)
	const staleCount = MaxMinecraftRemoteJobPageSize + 1
	for index := 0; index < staleCount; index++ {
		requestID := fmt.Sprintf("%032x", index+1)
		requestKey := fmt.Sprintf("stale-job-idempotency-key-%03d", index)
		request := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "status", requestID, requestKey,
			fmt.Sprintf("stale-job-body-%03d", index))
		if _, _, err := db.EnqueueMinecraftRemoteJob(ctx, request, now); err != nil {
			t.Fatalf("enqueue stale job %d: %v", index, err)
		}
	}
	placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	placement.Revision++
	placement.Epoch++
	storePlacementForRemoteJobTest(t, db, placement)
	validRequest := remoteJobEnqueueRequest(now.Add(time.Second), "owner-one", "runner-east", "survival-world", "status",
		"remote-valid-after-stale-batch-01", "remote-valid-after-stale-batch-key1", "valid-after-stale-batch")
	validRequest.PlacementRevision, validRequest.WorkloadEpoch = placement.Revision, placement.Epoch
	validJob, _, err := db.EnqueueMinecraftRemoteJob(ctx, validRequest, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}

	firstPoll := now.Add(2 * time.Second)
	if _, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000051", firstPoll), firstPoll); err != nil || found {
		t.Fatalf("first stale batch poll found=%v err=%v; want a committed cleanup batch and no job yet", found, err)
	}
	var canceled, queued, leased int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs WHERE state='cancelled'`).Scan(&canceled); err != nil || canceled != MaxMinecraftRemoteJobPageSize {
		t.Fatalf("canceled stale batch count=%d err=%v; want %d", canceled, err, MaxMinecraftRemoteJobPageSize)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs WHERE state='queued'`).Scan(&queued); err != nil || queued != 2 {
		t.Fatalf("queued count after first batch=%d err=%v; want one stale plus one valid", queued, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs WHERE job_id=? AND state='leased'`, validJob.JobID).Scan(&leased); err != nil || leased != 0 {
		t.Fatalf("later valid job was leased before stale batch drained: count=%d err=%v", leased, err)
	}

	secondPoll := now.Add(3 * time.Second)
	claimed, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000052", secondPoll), secondPoll)
	if err != nil || !found || claimed.JobID != validJob.JobID || claimed.State != MinecraftRemoteJobLeased {
		t.Fatalf("second poll did not advance to valid job: found=%v job=%#v err=%v", found, claimed, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs WHERE state='cancelled'`).Scan(&canceled); err != nil || canceled != staleCount {
		t.Fatalf("all stale queue rows were not durably drained: cancelled=%d err=%v; want %d", canceled, err, staleCount)
	}
}

func TestMinecraftRemoteJobHeartbeatIsBoundedAndReceiptTimed(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", false)
	heartbeat := MinecraftRunnerHeartbeatUpdate{RunnerVersion: "1.0.0", Platform: "linux-amd64", HearthsideVersion: "2.1.0",
		Capabilities: []string{"preflight", "status"}, ProfileID: "survival-world", RuntimeState: "stopped", HealthState: "ready",
		WorkloadEpoch: 1, ObservedAt: now.Add(-time.Minute)}
	if err := db.RecordMinecraftRunnerHeartbeat(ctx, runnerProof("runner-east", "00000000000000000000000000000011", now), heartbeat, now); err != nil {
		t.Fatal(err)
	}
	status, err := db.GetMinecraftRunnerHeartbeat(ctx, "owner-one", "runner-east")
	if err != nil || status.LastHeartbeatAt == nil || !status.LastHeartbeatAt.Equal(now) || status.LastObservedAt == nil || !status.LastObservedAt.Equal(heartbeat.ObservedAt) ||
		status.LastReportedRuntimeState != "stopped" || status.LastReportedWorkloadEpoch != 1 {
		t.Fatalf("heartbeat status=%#v err=%v", status, err)
	}
	bad := heartbeat
	bad.Capabilities = []string{"status", "preflight"}
	if err := db.RecordMinecraftRunnerHeartbeat(ctx, runnerProof("runner-east", "00000000000000000000000000000012", now), bad, now); !errors.Is(err, ErrMinecraftRemoteJobUnavailable) {
		t.Fatalf("unsorted capability list error=%v; want unavailable", err)
	}
	if _, err := db.GetMinecraftRunnerHeartbeat(ctx, "owner-two", "runner-east"); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("cross-owner heartbeat lookup error=%v; want unavailable", err)
	}
}

func TestMinecraftRemoteJobMutationRequiresExactPlacementPhaseAndRespectsSlots(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", true)
	local, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	remotePlacement := minecraftremote.Placement{OwnerID: local.OwnerID, ProfileID: local.ProfileID,
		ActiveLocation: minecraftremote.LocationRemote, TargetID: "runner-east", RuntimeState: minecraftremote.RuntimeRunning,
		Phase: minecraftremote.PhaseIdle, Epoch: 4, Revision: 7}
	if err := minecraftremote.ValidatePlacement(remotePlacement); err != nil {
		t.Fatalf("remote placement fixture invalid: %v", err)
	}
	storePlacementForRemoteJobTest(t, db, remotePlacement)
	statusRequest := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "status",
		"remote-job-status-before-stop-01", "remote-job-status-before-stop-key-1", "status-before-stop")
	statusRequest.PlacementRevision, statusRequest.WorkloadEpoch = remotePlacement.Revision, remotePlacement.Epoch
	if _, replay, err := db.EnqueueMinecraftRemoteJob(ctx, statusRequest, now); err != nil || replay {
		t.Fatalf("read-only status job was blocked: replay=%v err=%v", replay, err)
	}

	badStop := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "stop",
		"remote-job-stop-wrong-phase-01", "remote-job-stop-wrong-phase-key-1", "wrong-stop-phase")
	if _, _, err := db.EnqueueMinecraftRemoteJob(ctx, badStop, now); !errors.Is(err, ErrMinecraftRemoteJobUnavailable) {
		t.Fatalf("stop without exact workflow identity error=%v; want unavailable", err)
	}
	begin := placementTransitionRequest(remotePlacement, minecraftremote.ActionBeginRemoteStop,
		"remote-job-begin-stop-idempotency-01", "remote-job-begin-stop-request-0001", "remote-job-begin-stop")
	begin.Evidence.OwnerConfirmed = true
	begin.Evidence.LocalStopped = true
	begin.Evidence.JobID = strings.Repeat("e", 32)
	stopPermit, stopSignature, verifiedStopPermit := signTestRemoteStopPermit(t, now.Add(time.Second), remotePlacement.OwnerID,
		remotePlacement.TargetID, remotePlacement.ProfileID, begin.Evidence.JobID, remotePlacement.Epoch+1)
	begin.Evidence.StopPermit = &verifiedStopPermit
	transition, replay, err := db.AdvanceMinecraftPlacement(ctx, begin, now.Add(time.Second))
	if err != nil || replay || transition.ResultPlacement.Phase != minecraftremote.PhaseStoppingTarget {
		t.Fatalf("begin remote stop replay=%v transition=%#v err=%v", replay, transition, err)
	}
	current := transition.ResultPlacement
	stop := remoteJobEnqueueRequest(now.Add(2*time.Second), "owner-one", "runner-east", "survival-world", "stop",
		"remote-job-stop-authorized-0001", "remote-job-stop-authorized-idem-01", "authorized-stop")
	stop.PlacementRevision, stop.WorkloadEpoch = current.Revision, current.Epoch
	stop.PlacementJobID, stop.PlacementJobKind, stop.PlacementPhase = current.JobID, current.JobKind, current.Phase
	stop.StopPermit, stop.StopPermitSignature, stop.VerifiedStopPermit = stopPermit, stopSignature, &verifiedStopPermit
	wrongPermit, wrongSignature, wrongVerified := signTestRemoteStopPermit(t, now.Add(2*time.Second), current.OwnerID,
		current.TargetID, current.ProfileID, current.JobID, current.Epoch)
	wrongStop := stop
	wrongStop.RequestID = "remote-job-stop-different-permit-01"
	wrongStop.RequestKey = "remote-job-stop-different-permit-01"
	wrongStop.RequestDigest = placementRequestDigest("different-stop-permit")
	wrongStop.Audit.RequestID = wrongStop.RequestID
	wrongStop.StopPermit, wrongStop.StopPermitSignature, wrongStop.VerifiedStopPermit = wrongPermit, wrongSignature, &wrongVerified
	if _, _, err := db.EnqueueMinecraftRemoteJob(ctx, wrongStop, now.Add(2*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("different permit ID was accepted for the active placement: %v", err)
	}
	queued, replay, err := db.EnqueueMinecraftRemoteJob(ctx, stop, now.Add(2*time.Second))
	if err != nil || replay || queued.State != MinecraftRemoteJobQueued || queued.Kind != MinecraftRemoteJobStop ||
		queued.StopPermit == nil || *queued.StopPermit != stopPermit || queued.StopPermitSignature != stopSignature {
		t.Fatalf("phase-authorized stop replay=%v job=%#v err=%v", replay, queued, err)
	}
	storedStop, err := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", queued.JobID)
	if err != nil || storedStop.StopPermit == nil || *storedStop.StopPermit != stopPermit || storedStop.StopPermitSignature != stopSignature {
		t.Fatalf("stored stop permit job=%#v err=%v", storedStop, err)
	}
	retryStop := stop
	retryStop.RequestID = "remote-job-stop-authorized-replay-1"
	retryStop.Audit.RequestID = retryStop.RequestID
	replayedStop, replay, err := db.EnqueueMinecraftRemoteJob(ctx, retryStop, now.Add(2500*time.Millisecond))
	if err != nil || !replay || replayedStop.JobID != queued.JobID || replayedStop.StopPermit == nil ||
		*replayedStop.StopPermit != stopPermit || replayedStop.StopPermitSignature != stopSignature {
		t.Fatalf("stop permit replay=%v job=%#v err=%v", replay, replayedStop, err)
	}
	secondStop := stop
	secondStop.RequestID = "remote-job-stop-second-request-01"
	secondStop.RequestKey = "remote-job-stop-second-idem-key-01"
	secondStop.RequestDigest = placementRequestDigest("second-stop")
	secondStop.Audit.RequestID = secondStop.RequestID
	if _, _, err := db.EnqueueMinecraftRemoteJob(ctx, secondStop, now.Add(3*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("second active mutating job error=%v; want slot conflict", err)
	}
	if _, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000031", now.Add(4*time.Second)), now.Add(4*time.Second)); err != nil || found {
		t.Fatalf("mutating stop leaked into read-only claim API found=%v err=%v", found, err)
	}
}

func TestMinecraftRemoteStopPermitSchemaV41MigratesVersion40Rows(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	now := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", false)
	request := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "status",
		"remote-job-v40-status-request-0001", "remote-job-v40-status-idempotency-01", "v40-status")
	job, _, err := db.EnqueueMinecraftRemoteJob(ctx, request, now)
	if err != nil {
		t.Fatalf("create version-40 remote job fixture: %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `ALTER TABLE minecraft_remote_jobs DROP COLUMN remote_stop_permit_signature;
		ALTER TABLE minecraft_remote_jobs DROP COLUMN remote_stop_permit_json;
		DELETE FROM schema_migrations WHERE version>40;
		INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(40,'2026-11-27T00:00:00.000000000Z');`); err != nil {
		t.Fatalf("prepare version-40 database: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open version-40 database: %v", err)
	}
	defer migrated.Close()
	got, err := migrated.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", job.JobID)
	if err != nil || got.Kind != MinecraftRemoteJobStatus || got.StopPermit != nil || got.StopPermitSignature != "" {
		t.Fatalf("version-40 job after migration=%#v err=%v", got, err)
	}
	if _, err := migrated.db.ExecContext(ctx, `UPDATE minecraft_remote_jobs SET remote_stop_permit_signature='short' WHERE job_id=?`, job.JobID); err == nil {
		t.Fatal("schema accepted a partial remote-stop permit")
	}
}

func TestBeginMinecraftRemoteStopCommitsFenceJobPermitAndAuditTogether(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	current, request := prepareMinecraftRemoteStopBegin(t, db, now)

	result, err := db.BeginMinecraftRemoteStop(ctx, request, now)
	if err != nil || result.Replayed || result.PlacementJob.State != "active" || result.RemoteJob.Kind != MinecraftRemoteJobStop {
		t.Fatalf("remote stop begin result=%#v err=%v", result, err)
	}
	wantEpoch := current.Epoch + 1
	if result.PlacementJob.ResultPlacement.Phase != minecraftremote.PhaseStoppingTarget ||
		result.PlacementJob.ResultPlacement.Epoch != wantEpoch || result.RemoteJob.WorkloadEpoch != wantEpoch ||
		result.RemoteJob.PlacementJobID != result.PlacementJob.WorkflowID || result.RemoteJob.StopPermit == nil ||
		result.RemoteJob.StopPermit.JobID != result.PlacementJob.WorkflowID || result.RemoteJob.StopPermit.Epoch != wantEpoch ||
		result.RemoteJob.StopPermitSignature != request.VerifiedPermit.Signature() {
		t.Fatalf("remote stop fence/job/permit binding is incomplete: %#v", result)
	}
	storedPlacement, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil || storedPlacement != result.PlacementJob.ResultPlacement {
		t.Fatalf("stored placement=%#v err=%v; want transaction result %#v", storedPlacement, err, result.PlacementJob.ResultPlacement)
	}
	storedJob, err := db.GetMinecraftRemoteJob(ctx, request.OwnerSubject, request.ProfileID, result.RemoteJob.JobID)
	if err != nil || storedJob.StopPermit == nil || *storedJob.StopPermit != *result.RemoteJob.StopPermit ||
		storedJob.StopPermitSignature != result.RemoteJob.StopPermitSignature {
		t.Fatalf("persisted signed stop job=%#v err=%v", storedJob, err)
	}
	var auditCount, placementJobCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.remote-stop.begin'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("begin audit count=%d err=%v; want one", auditCount, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_placement_jobs WHERE action='begin-remote-stop'`).Scan(&placementJobCount); err != nil || placementJobCount != 1 {
		t.Fatalf("placement job count=%d err=%v; want one", placementJobCount, err)
	}

	// An exact retry may reuse the original permit after its issuance window;
	// the store verifies its identity against the immutable job and cannot
	// create a replacement permit or a second audit event.
	retry := request
	retry.RequestID = "remote-stop-begin-replay-request-0001"
	retry.Audit.RequestID = retry.RequestID
	replayed, err := db.BeginMinecraftRemoteStop(ctx, retry, now.Add(minecraftremote.MaxRemoteStopPermitLifetime+time.Second))
	if err != nil || !replayed.Replayed || replayed.PlacementJob.ID != result.PlacementJob.ID ||
		replayed.RemoteJob.JobID != result.RemoteJob.JobID || replayed.RemoteJob.StopPermitSignature != result.RemoteJob.StopPermitSignature {
		t.Fatalf("expired-permit replay=%#v err=%v", replayed, err)
	}
	differentPermit, _, differentVerified := signTestRemoteStopPermit(t, now, current.OwnerID, current.TargetID, current.ProfileID,
		request.VerifiedPermit.JobID(), current.Epoch+1)
	wrongRetry := request
	wrongRetry.VerifiedPermit = &differentVerified
	if differentPermit.PermitID == request.VerifiedPermit.PermitID() {
		t.Fatal("test setup generated the same permit ID for a different retry")
	}
	if _, err := db.BeginMinecraftRemoteStop(ctx, wrongRetry, now.Add(minecraftremote.MaxRemoteStopPermitLifetime+time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("retry with a different permit ID error=%v; want conflict", err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.remote-stop.begin'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("replay audit count=%d err=%v; want unchanged one", auditCount, err)
	}
}

func TestBeginMinecraftRemoteStopRejectsStaleHeartbeatAndWrongPermitWithoutMutation(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	t.Run("missing permit", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		current, request := prepareMinecraftRemoteStopBegin(t, db, now)
		request.VerifiedPermit = nil
		if _, err := db.BeginMinecraftRemoteStop(ctx, request, now); !errors.Is(err, ErrMinecraftRemoteJobUnavailable) {
			t.Fatalf("missing permit error=%v; want unavailable", err)
		}
		assertRemoteStopBeginUnchanged(t, db, current, request)
	})
	t.Run("stale heartbeat", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		current, request := prepareMinecraftRemoteStopBegin(t, db, now)
		if _, err := db.BeginMinecraftRemoteStop(ctx, request, now.Add(MinecraftRunnerHeartbeatFreshness+time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
			t.Fatalf("stale heartbeat error=%v; want conflict", err)
		}
		assertRemoteStopBeginUnchanged(t, db, current, request)
	})

	t.Run("wrong owner permit", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		current, request := prepareMinecraftRemoteStopBegin(t, db, now)
		_, _, verified := signTestRemoteStopPermit(t, now, strings.Repeat("b", 32), current.TargetID,
			current.ProfileID, strings.Repeat("c", 32), current.Epoch+1)
		request.VerifiedPermit = &verified
		request.Audit.RequestID = request.RequestID
		if _, err := db.BeginMinecraftRemoteStop(ctx, request, now); !errors.Is(err, ErrMinecraftRemoteJobUnavailable) {
			t.Fatalf("wrong owner permit error=%v; want unavailable", err)
		}
		assertRemoteStopBeginUnchanged(t, db, current, request)
	})
}

func TestBeginMinecraftRemoteStopRollsBackAllRowsWhenAuditFails(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	current, request := prepareMinecraftRemoteStopBegin(t, db, now)
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_remote_stop_begin_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.placement.remote-stop.begin' BEGIN SELECT RAISE(ABORT,'blocked'); END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BeginMinecraftRemoteStop(ctx, request, now); err == nil {
		t.Fatal("remote stop begin committed despite audit insertion failure")
	}
	assertRemoteStopBeginUnchanged(t, db, current, request)
	var remoteJobs, placementJobs int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs`).Scan(&remoteJobs); err != nil || remoteJobs != 0 {
		t.Fatalf("remote jobs after rollback=%d err=%v; want none", remoteJobs, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_placement_jobs WHERE action='begin-remote-stop'`).Scan(&placementJobs); err != nil || placementJobs != 0 {
		t.Fatalf("placement jobs after rollback=%d err=%v; want none", placementJobs, err)
	}
}

func TestCompleteMinecraftRemoteStopAtomicallyConsumesNonceAndReleasesFence(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	beginResult, leaseID := beginAndRunTestRemoteStop(t, db, now)
	result := MinecraftRemoteJobResult{Code: "stopped", RuntimeState: "stopped", ProfileID: "survival-world",
		WorkloadEpoch: beginResult.RemoteJob.WorkloadEpoch}
	request := MinecraftRemoteStopCompletionRequest{Proof: runnerProof("runner-east", strings.Repeat("1", 32), now.Add(2*time.Second)),
		JobID: beginResult.RemoteJob.JobID, LeaseID: leaseID, Result: result}
	completed, err := db.CompleteMinecraftRemoteStop(ctx, request, now.Add(2*time.Second))
	if err != nil || completed.Replayed || completed.RemoteJob.State != MinecraftRemoteJobSucceeded ||
		completed.RemoteJob.Result != result || completed.PlacementJob.Action != string(minecraftremote.ActionRemoteStopped) ||
		completed.PlacementJob.State != "succeeded" || completed.PlacementJob.WorkflowID != beginResult.PlacementJob.WorkflowID {
		t.Fatalf("remote-stop completion=%#v err=%v", completed, err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil || placement.Phase != minecraftremote.PhaseIdle || placement.ActiveLocation != minecraftremote.LocationRemote ||
		placement.RuntimeState != minecraftremote.RuntimeStopped || placement.TargetID != "runner-east" || placement.Epoch != beginResult.RemoteJob.WorkloadEpoch ||
		placement.PermitID != "" || placement.PermitExpiresAt != 0 {
		t.Fatalf("completed placement=%#v err=%v", placement, err)
	}
	stored, err := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", beginResult.RemoteJob.JobID)
	if err != nil || stored.State != MinecraftRemoteJobSucceeded || stored.LeaseID != "" || stored.FinishedAt == nil || stored.Result != result {
		t.Fatalf("stored completed job=%#v err=%v", stored, err)
	}

	retry := request
	retry.Proof = runnerProof("runner-east", strings.Repeat("2", 32), now.Add(3*time.Second))
	replayed, err := db.CompleteMinecraftRemoteStop(ctx, retry, now.Add(3*time.Second))
	if err != nil || !replayed.Replayed || replayed.PlacementJob.ID != completed.PlacementJob.ID || replayed.RemoteJob.JobID != completed.RemoteJob.JobID {
		t.Fatalf("fresh-nonce result replay=%#v err=%v", replayed, err)
	}
	if _, err := db.CompleteMinecraftRemoteStop(ctx, request, now.Add(4*time.Second)); !errors.Is(err, ErrMinecraftRunnerNonceReplay) {
		t.Fatalf("same signed request replay error=%v; want nonce replay", err)
	}

	var completionAudits, completedPlacementRecords int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.remote-stop.complete'`).Scan(&completionAudits); err != nil || completionAudits != 1 {
		t.Fatalf("completion audit count=%d err=%v; want one", completionAudits, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_placement_jobs WHERE action='remote-stopped'`).Scan(&completedPlacementRecords); err != nil || completedPlacementRecords != 1 {
		t.Fatalf("completion placement record count=%d err=%v; want one", completedPlacementRecords, err)
	}
}

func TestCompleteMinecraftRemoteStopRejectsBadResultsAndGenericSuccessBypass(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	t.Run("wrong profile result", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		beginResult, leaseID := beginAndRunTestRemoteStop(t, db, now)
		request := MinecraftRemoteStopCompletionRequest{Proof: runnerProof("runner-east", strings.Repeat("3", 32), now.Add(2*time.Second)),
			JobID: beginResult.RemoteJob.JobID, LeaseID: leaseID, Result: MinecraftRemoteJobResult{Code: "stopped", RuntimeState: "stopped",
				ProfileID: "other-world", WorkloadEpoch: beginResult.RemoteJob.WorkloadEpoch}}
		if _, err := db.CompleteMinecraftRemoteStop(ctx, request, now.Add(2*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
			t.Fatalf("wrong profile result error=%v; want conflict", err)
		}
		placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
		stored, jobErr := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", beginResult.RemoteJob.JobID)
		if err != nil || jobErr != nil || placement.Phase != minecraftremote.PhaseStoppingTarget || stored.State != MinecraftRemoteJobRunning {
			t.Fatalf("rejected result mutated state: placement=%#v job=%#v errs=%v/%v", placement, stored, err, jobErr)
		}
	})

	t.Run("generic success cannot release remote stop", func(t *testing.T) {
		db := openWorkerTestStore(t)
		defer db.Close()
		beginResult, leaseID := beginAndRunTestRemoteStop(t, db, now)
		result := MinecraftRemoteJobResult{Code: "stopped", RuntimeState: "stopped", ProfileID: "survival-world",
			WorkloadEpoch: beginResult.RemoteJob.WorkloadEpoch}
		request := MinecraftRemoteJobUpdateRequest{Proof: runnerProof("runner-east", strings.Repeat("4", 32), now.Add(2*time.Second)),
			JobID: beginResult.RemoteJob.JobID, LeaseID: leaseID, State: MinecraftRemoteJobSucceeded,
			Phase: MinecraftRemoteJobPhaseCompleted, Progress: 100, Result: result}
		if _, err := db.UpdateMinecraftRemoteJob(ctx, request, now.Add(2*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
			t.Fatalf("generic success bypass error=%v; want conflict", err)
		}
		placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
		if err != nil || placement.Phase != minecraftremote.PhaseStoppingTarget {
			t.Fatalf("generic update released stop fence: placement=%#v err=%v", placement, err)
		}
	})
}

func TestCompleteMinecraftRemoteStopRejectsPlacementPermitMismatch(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name   string
		mutate func(*minecraftremote.Placement)
	}{
		{name: "permit ID", mutate: func(placement *minecraftremote.Placement) {
			placement.PermitID = strings.Repeat("f", 32)
		}},
		{name: "expiry", mutate: func(placement *minecraftremote.Placement) {
			placement.PermitExpiresAt++
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := openWorkerTestStore(t)
			defer db.Close()
			now := time.Now().UTC().Truncate(time.Second)
			beginResult, leaseID := beginAndRunTestRemoteStop(t, db, now)
			placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
			if err != nil {
				t.Fatal(err)
			}
			test.mutate(&placement)
			encoded, err := json.Marshal(placement)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.db.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?
				WHERE owner_subject='owner-one' AND profile_id='survival-world'`, string(encoded)); err != nil {
				t.Fatal(err)
			}
			request := MinecraftRemoteStopCompletionRequest{Proof: runnerProof("runner-east", strings.Repeat("7", 32), now.Add(2*time.Second)),
				JobID: beginResult.RemoteJob.JobID, LeaseID: leaseID, Result: MinecraftRemoteJobResult{Code: "stopped", RuntimeState: "stopped",
					ProfileID: "survival-world", WorkloadEpoch: beginResult.RemoteJob.WorkloadEpoch}}
			if _, err := db.CompleteMinecraftRemoteStop(ctx, request, now.Add(2*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
				t.Fatalf("completion accepted placement with mismatched %s: %v", test.name, err)
			}
			stored, err := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", beginResult.RemoteJob.JobID)
			if err != nil || stored.State != MinecraftRemoteJobRunning {
				t.Fatalf("rejected completion changed stop job: %#v err=%v", stored, err)
			}
		})
	}
}

func TestCompleteMinecraftRemoteStopRollsBackOnAuditFailure(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	beginResult, leaseID := beginAndRunTestRemoteStop(t, db, now)
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_remote_stop_complete_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.placement.remote-stop.complete' BEGIN SELECT RAISE(ABORT,'blocked'); END;`); err != nil {
		t.Fatal(err)
	}
	request := MinecraftRemoteStopCompletionRequest{Proof: runnerProof("runner-east", strings.Repeat("5", 32), now.Add(2*time.Second)),
		JobID: beginResult.RemoteJob.JobID, LeaseID: leaseID, Result: MinecraftRemoteJobResult{Code: "stopped", RuntimeState: "stopped",
			ProfileID: "survival-world", WorkloadEpoch: beginResult.RemoteJob.WorkloadEpoch}}
	if _, err := db.CompleteMinecraftRemoteStop(ctx, request, now.Add(2*time.Second)); err == nil {
		t.Fatal("remote stop completion committed despite audit insertion failure")
	}
	placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	job, jobErr := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", beginResult.RemoteJob.JobID)
	if err != nil || jobErr != nil || placement.Phase != minecraftremote.PhaseStoppingTarget || job.State != MinecraftRemoteJobRunning ||
		job.LeaseID != leaseID || job.Result != (MinecraftRemoteJobResult{}) {
		t.Fatalf("audit failure did not roll back completion: placement=%#v job=%#v errs=%v/%v", placement, job, err, jobErr)
	}
	var nonceCount, completionRecords int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id='runner-east' AND request_id=?`, request.Proof.RequestID).Scan(&nonceCount); err != nil || nonceCount != 0 {
		t.Fatalf("completion nonce after rollback=%d err=%v; want none", nonceCount, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_placement_jobs WHERE action='remote-stopped'`).Scan(&completionRecords); err != nil || completionRecords != 0 {
		t.Fatalf("completion records after rollback=%d err=%v; want none", completionRecords, err)
	}
}

func TestRemoteStopRejectsGenericFailureAndExpiryJournalsUncertaintyAtomically(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	beginResult, leaseID := beginAndRunTestRemoteStop(t, db, now)
	failedAt := now.Add(2 * time.Second)
	if _, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
		Proof: runnerProof("runner-east", strings.Repeat("7", 32), failedAt), JobID: beginResult.RemoteJob.JobID,
		LeaseID: leaseID, State: MinecraftRemoteJobFailed, Phase: MinecraftRemoteJobPhaseFailed, Progress: 5,
		Result: MinecraftRemoteJobResult{Code: "unavailable"},
	}, failedAt); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("generic failed stop result error=%v; want conflict", err)
	}
	stillRunning, err := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", beginResult.RemoteJob.JobID)
	if err != nil || stillRunning.State != MinecraftRemoteJobRunning || stillRunning.LeaseID != leaseID {
		t.Fatalf("rejected generic failure changed running stop job=%#v err=%v", stillRunning, err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil || placement.Phase != minecraftremote.PhaseStoppingTarget || placement.RuntimeState != minecraftremote.RuntimeUnknown ||
		placement.Epoch != beginResult.RemoteJob.WorkloadEpoch || placement.JobID != beginResult.RemoteJob.PlacementJobID {
		t.Fatalf("rejected generic failure released or changed fence: placement=%#v err=%v", placement, err)
	}
	expiredAt := stillRunning.LeaseExpiresAt.Add(time.Second)
	if _, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", strings.Repeat("8", 32), expiredAt), expiredAt); err != nil || found {
		t.Fatalf("expired remote stop was redelivered found=%v err=%v", found, err)
	}
	placement, err = db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	uncertain, jobErr := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", beginResult.RemoteJob.JobID)
	if err != nil || jobErr != nil || placement.Phase != minecraftremote.PhaseUncertain || placement.RuntimeState != minecraftremote.RuntimeUnknown ||
		placement.Epoch != stillRunning.WorkloadEpoch || placement.JobID != stillRunning.PlacementJobID || placement.Revision != stillRunning.PlacementRevision+1 ||
		uncertain.State != MinecraftRemoteJobUncertain || uncertain.Result.Code != "lease_expired" || uncertain.LeaseID != "" {
		t.Fatalf("expired stop did not atomically move job and placement to uncertainty: placement=%#v job=%#v err=%v jobErr=%v", placement, uncertain, err, jobErr)
	}
	jobs, err := db.ListMinecraftPlacementJobs(ctx, "owner-one", "survival-world", MaxMinecraftPlacementJobPageSize)
	if err != nil {
		t.Fatal(err)
	}
	foundJournal := false
	for _, job := range jobs {
		if job.Action == string(minecraftremote.ActionMarkUncertain) && job.State == "uncertain" &&
			job.PlacementJobID == placement.JobID && job.ResultingRevision == placement.Revision {
			foundJournal = true
		}
	}
	if !foundJournal {
		t.Fatalf("expired remote stop has no matching uncertainty journal: %#v", jobs)
	}
}

func beginAndRunTestRemoteStop(t *testing.T, db *Store, now time.Time) (MinecraftRemoteStopBeginResult, string) {
	t.Helper()
	ctx := context.Background()
	_, request := prepareMinecraftRemoteStopBegin(t, db, now)
	beginResult, err := db.BeginMinecraftRemoteStop(ctx, request, now)
	if err != nil {
		t.Fatalf("begin test remote stop: %v", err)
	}
	leaseID := strings.Repeat("f", 32)
	leaseExpiry := now.Add(MinecraftRemoteJobLeaseLifetime)
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_remote_jobs SET state='leased',phase='claimed',attempt_count=1,lease_id=?,lease_expires_at=?,updated_at=?
		WHERE job_id=? AND state='queued'`, leaseID, timestamp(leaseExpiry), timestamp(now), beginResult.RemoteJob.JobID); err != nil {
		t.Fatalf("prepare runner lease: %v", err)
	}
	if _, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
		Proof: runnerProof("runner-east", strings.Repeat("6", 32), now.Add(time.Second)), JobID: beginResult.RemoteJob.JobID,
		LeaseID: leaseID, State: MinecraftRemoteJobRunning, Phase: MinecraftRemoteJobPhaseStopping, Progress: 0,
	}, now.Add(time.Second)); err != nil {
		t.Fatalf("start test remote stop: %v", err)
	}
	return beginResult, leaseID
}

func prepareMinecraftRemoteStopBegin(t *testing.T, db *Store, now time.Time) (minecraftremote.Placement, MinecraftRemoteStopBeginRequest) {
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
		t.Fatalf("record target heartbeat: %v", err)
	}
	_, _, verified := signTestRemoteStopPermit(t, now, current.OwnerID, current.TargetID, current.ProfileID,
		strings.Repeat("e", 32), current.Epoch+1)
	requestID := "remote-stop-begin-request-0001"
	request := MinecraftRemoteStopBeginRequest{
		OwnerSubject: "owner-one", DeviceID: "owner-device", RunnerID: current.TargetID, ProfileID: current.ProfileID,
		RequestID: requestID, RequestKey: "remote-stop-begin-idempotency-0001", RequestDigest: placementRequestDigest("remote-stop-begin"),
		ExpectedRevision: current.Revision, ExpectedEpoch: current.Epoch, VerifiedPermit: &verified,
		Audit: AuditEvent{RequestID: requestID, ActorSubject: "owner-one", DeviceID: "owner-device",
			Action: "minecraft.placement.remote-stop.begin", Target: current.ProfileID, Result: "success"},
	}
	return current, request
}

func signTestRemoteStopPermit(t *testing.T, now time.Time, ownerID, runnerID, profileID, workflowID string, epoch uint64) (minecraftremote.RemoteStopPermit, string, minecraftremote.VerifiedRemoteStopPermit) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	permitID, err := minecraftremote.NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	permit, err := minecraftremote.NewRemoteStopPermit(ownerID, runnerID, profileID, workflowID, epoch, now,
		now.Add(minecraftremote.MaxRemoteStopPermitLifetime), permitID, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := minecraftremote.SignRemoteStopPermit(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := minecraftremote.VerifyRemoteStopPermit(permit, signature, publicKey,
		minecraftremote.RemoteStopPermitExpectation{OwnerID: ownerID, TargetID: runnerID, ProfileID: profileID, JobID: workflowID, Epoch: epoch}, now)
	if err != nil {
		t.Fatal(err)
	}
	return permit, signature, verified
}

func assertRemoteStopBeginUnchanged(t *testing.T, db *Store, before minecraftremote.Placement, request MinecraftRemoteStopBeginRequest) {
	t.Helper()
	ctx := context.Background()
	after, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil || after != before {
		t.Fatalf("placement changed after rejected transaction: before=%#v after=%#v err=%v", before, after, err)
	}
	var remoteJobs, stopTransitions int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs`).Scan(&remoteJobs); err != nil || remoteJobs != 0 {
		t.Fatalf("remote jobs after rejected begin=%d err=%v; want none", remoteJobs, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_placement_jobs WHERE action='begin-remote-stop'`).Scan(&stopTransitions); err != nil || stopTransitions != 0 {
		t.Fatalf("placement stop records after rejected begin=%d err=%v; want none", stopTransitions, err)
	}
}

func TestMinecraftRemoteStopSchemaV42RebuildPreservesVersion41Jobs(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	now := time.Now().UTC().Truncate(time.Second)
	current, beginRequest := prepareMinecraftRemoteStopBegin(t, db, now)
	statusRequest := remoteJobEnqueueRequest(now, "owner-one", current.TargetID, current.ProfileID, "status",
		"remote-stop-v41-status-request-01", "remote-stop-v41-status-idempotency-01", "remote-stop-v41-status")
	statusRequest.PlacementRevision, statusRequest.WorkloadEpoch = current.Revision, current.Epoch
	statusJob, _, err := db.EnqueueMinecraftRemoteJob(ctx, statusRequest, now)
	if err != nil {
		t.Fatalf("create version-41 status job: %v", err)
	}
	stopResult, err := db.BeginMinecraftRemoteStop(ctx, beginRequest, now)
	if err != nil || stopResult.RemoteJob.StopPermit == nil {
		t.Fatalf("create version-41 remote-stop job: result=%#v err=%v", stopResult, err)
	}
	wantStopJob := stopResult.RemoteJob
	downgradeMinecraftRemoteJobsToV41ForTest(t, db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("migrate version-41 database: %v", err)
	}
	defer migrated.Close()
	statusAfter, err := migrated.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", statusJob.JobID)
	if err != nil || statusAfter.Kind != MinecraftRemoteJobStatus || statusAfter.StopPermit != nil {
		t.Fatalf("version-41 status job after schema 42=%#v err=%v", statusAfter, err)
	}
	stopAfter, err := migrated.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", wantStopJob.JobID)
	if err != nil || stopAfter.StopPermit == nil || *stopAfter.StopPermit != *wantStopJob.StopPermit ||
		stopAfter.StopPermitSignature != wantStopJob.StopPermitSignature || stopAfter.State != MinecraftRemoteJobQueued {
		t.Fatalf("version-41 stop job after schema 42=%#v err=%v", stopAfter, err)
	}
	if _, err := migrated.db.ExecContext(ctx, `UPDATE minecraft_remote_jobs SET state='succeeded',phase='completed',progress=100,
		result_code='stopped',result_runtime_state='stopped',result_profile_id=profile_id,result_epoch=workload_epoch,
		finished_at=updated_at WHERE job_id=?`, statusJob.JobID); err == nil {
		t.Fatal("schema 42 allowed the explicit stop success code on a status job")
	}
}

func downgradeMinecraftRemoteJobsToV41ForTest(t *testing.T, db *Store) {
	t.Helper()
	ctx := context.Background()
	var tableSQL string
	if err := db.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='minecraft_remote_jobs'`).Scan(&tableSQL); err != nil {
		t.Fatalf("read schema-42 table DDL: %v", err)
	}
	startToken := `(state='succeeded' AND phase='completed' AND progress=100 AND (result_code='ok' OR`
	endToken := `result_epoch=workload_epoch)))`
	start := strings.Index(tableSQL, startToken)
	if start < 0 {
		t.Fatal("schema-42 success constraint not found")
	}
	endRelative := strings.Index(tableSQL[start:], endToken)
	if endRelative < 0 {
		t.Fatal("schema-42 stop-success constraint terminator not found")
	}
	end := start + endRelative + len(endToken)
	v41TableSQL := tableSQL[:start] + `(state='succeeded' AND phase='completed' AND progress=100 AND result_code='ok')` + tableSQL[end:]
	for _, index := range []string{
		"minecraft_remote_jobs_owner_created_idx", "minecraft_remote_jobs_runner_queue_idx",
		"minecraft_remote_jobs_active_runner_idx", "minecraft_remote_jobs_active_profile_idx",
	} {
		if _, err := db.db.ExecContext(ctx, `DROP INDEX IF EXISTS `+index); err != nil {
			t.Fatalf("drop index for version-41 fixture: %v", err)
		}
	}
	if _, err := db.db.ExecContext(ctx, `ALTER TABLE minecraft_remote_jobs RENAME TO minecraft_remote_jobs_v42_fixture`); err != nil {
		t.Fatalf("rename schema-42 fixture table: %v", err)
	}
	if _, err := db.db.ExecContext(ctx, v41TableSQL); err != nil {
		t.Fatalf("create version-41 table fixture: %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO minecraft_remote_jobs SELECT * FROM minecraft_remote_jobs_v42_fixture; DROP TABLE minecraft_remote_jobs_v42_fixture;
		CREATE INDEX minecraft_remote_jobs_owner_created_idx ON minecraft_remote_jobs(owner_subject,profile_id,created_at DESC,job_id);
		CREATE INDEX minecraft_remote_jobs_runner_queue_idx ON minecraft_remote_jobs(runner_id,state,created_at,job_id);
		CREATE UNIQUE INDEX minecraft_remote_jobs_active_runner_idx ON minecraft_remote_jobs(runner_id)
			WHERE kind NOT IN ('status','preflight') AND state IN ('queued','leased','running','uncertain');
		CREATE UNIQUE INDEX minecraft_remote_jobs_active_profile_idx ON minecraft_remote_jobs(owner_subject,profile_id)
			WHERE kind NOT IN ('status','preflight') AND state IN ('queued','leased','running','uncertain');
		UPDATE schema_migrations SET version=41;`); err != nil {
		t.Fatalf("populate version-41 fixture: %v", err)
	}
}

func TestMinecraftRemoteJobRevocationCancelsAndFencesAtomically(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", true)
	initial, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	remotePlacement := minecraftremote.Placement{OwnerID: initial.OwnerID, ProfileID: initial.ProfileID,
		ActiveLocation: minecraftremote.LocationRemote, TargetID: "runner-east", RuntimeState: minecraftremote.RuntimeRunning,
		Phase: minecraftremote.PhaseIdle, Epoch: 4, Revision: 7}
	if err := minecraftremote.ValidatePlacement(remotePlacement); err != nil {
		t.Fatalf("remote placement fixture invalid: %v", err)
	}
	storePlacementForRemoteJobTest(t, db, remotePlacement)

	queuedRequest := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "status",
		"remote-revoke-queued-request-0001", "remote-revoke-queued-idempotency-01", "queued-status")
	queuedRequest.PlacementRevision, queuedRequest.WorkloadEpoch = remotePlacement.Revision, remotePlacement.Epoch
	queued, _, err := db.EnqueueMinecraftRemoteJob(ctx, queuedRequest, now)
	if err != nil {
		t.Fatal(err)
	}
	runningRequest := remoteJobEnqueueRequest(now.Add(time.Second), "owner-one", "runner-east", "survival-world", "preflight",
		"remote-revoke-running-request-001", "remote-revoke-running-idempotency-01", "running-preflight")
	runningRequest.PlacementRevision, runningRequest.WorkloadEpoch = remotePlacement.Revision, remotePlacement.Epoch
	running, _, err := db.EnqueueMinecraftRemoteJob(ctx, runningRequest, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	lease, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof("runner-east", "00000000000000000000000000000021", now.Add(2*time.Second)), now.Add(2*time.Second))
	if err != nil || !found || lease.JobID != queued.JobID {
		t.Fatalf("lease before revoke found=%v job=%#v err=%v", found, lease, err)
	}
	startAt := now.Add(3 * time.Second)
	if _, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
		Proof: runnerProof("runner-east", "00000000000000000000000000000022", startAt), JobID: lease.JobID, LeaseID: lease.LeaseID,
		State: MinecraftRemoteJobRunning, Phase: MinecraftRemoteJobPhaseChecking, Progress: 0,
	}, startAt); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetMinecraftRunnerState(ctx, "owner-one", "runner-east", "revoked", now.Add(4*time.Second),
		minecraftRunnerAudit("runner-revoke-request-0001", "owner-one", "owner-device", "runner-east", "minecraft.runner.revoke")); err != nil {
		t.Fatal(err)
	}
	queuedAfter, err := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", running.JobID)
	if err != nil || queuedAfter.State != MinecraftRemoteJobCancelled {
		t.Fatalf("queued job after revocation=%#v err=%v", queuedAfter, err)
	}
	runningAfter, err := db.GetMinecraftRemoteJob(ctx, "owner-one", "survival-world", lease.JobID)
	if err != nil || runningAfter.State != MinecraftRemoteJobUncertain || runningAfter.Result.Code != "uncertain" || runningAfter.LeaseID != "" {
		t.Fatalf("active job after revocation=%#v err=%v", runningAfter, err)
	}
	fenced, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil || fenced.Phase != minecraftremote.PhaseUncertain || fenced.ActiveLocation != minecraftremote.LocationUnknown ||
		fenced.PendingLocation != minecraftremote.LocationRemote || fenced.RuntimeState != minecraftremote.RuntimeUnknown ||
		fenced.Epoch != remotePlacement.Epoch+1 || fenced.JobKind != minecraftremote.JobOffload ||
		fenced.PermitID != "" || fenced.PermitExpiresAt != 0 {
		t.Fatalf("revocation placement fence=%#v err=%v", fenced, err)
	}
	fenceJobs, err := db.ListMinecraftPlacementJobs(ctx, "owner-one", "survival-world", 10)
	if err != nil {
		t.Fatalf("read revocation placement history: %v", err)
	}
	foundRevocationFence := false
	for _, job := range fenceJobs {
		if job.Action == "runner-revoked-fence" {
			foundRevocationFence = job.ID != "" && job.WorkflowID != "" && job.State == "uncertain" &&
				job.WorkflowKind == minecraftremote.JobOffload && job.PlacementJobID == job.WorkflowID && job.PlacementJobKind == minecraftremote.JobOffload &&
				job.ResultPlacement.JobID == job.WorkflowID && job.ResultPlacement.JobKind == minecraftremote.JobOffload &&
				job.ResultPlacement.ActiveLocation == minecraftremote.LocationUnknown && job.ResultPlacement.PendingLocation == minecraftremote.LocationRemote &&
				job.ResultPlacement.PermitID == "" && job.ResultPlacement.PermitExpiresAt == 0
		}
	}
	if !foundRevocationFence {
		t.Fatal("runner revocation did not record a permit-free, non-stop uncertainty fence")
	}
	if _, err := db.GetMinecraftRunnerForNodeRequest(ctx, "runner-east"); !errors.Is(err, ErrMinecraftRunnerUnavailable) {
		t.Fatalf("revoked runner authentication lookup error=%v; want unavailable", err)
	}
}

func TestMinecraftRemoteJobEnqueueSameKeyConcurrency(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, now, "runner-east", "survival-world", false)
	const count = 12
	var wg sync.WaitGroup
	var mu sync.Mutex
	var jobID string
	errorsFound := make([]error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			request := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "status",
				fmt.Sprintf("remote-concurrent-request-%013x", index), "remote-concurrent-idempotency-key-1", "concurrent-status")
			job, _, err := db.EnqueueMinecraftRemoteJob(ctx, request, now)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errorsFound[index] = err
				return
			}
			if jobID == "" {
				jobID = job.JobID
			} else if jobID != job.JobID {
				errorsFound[index] = fmt.Errorf("same idempotency key created two job IDs: %s and %s", jobID, job.JobID)
			}
			if !job.CreatedAt.Equal(now) {
				errorsFound[index] = errors.New("idempotent replay returned a different job snapshot")
			}
		}(i)
	}
	wg.Wait()
	for _, err := range errorsFound {
		if err != nil {
			t.Fatal(err)
		}
	}
	var jobs int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs WHERE owner_subject='owner-one' AND profile_id='survival-world'`).Scan(&jobs); err != nil || jobs != 1 {
		t.Fatalf("concurrent idempotency job count=%d err=%v; want one", jobs, err)
	}
}

func TestMinecraftRemoteJobRejectsUnqueueableImportAndBadSuccessShapes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	request := remoteJobEnqueueRequest(now, "owner-one", "runner-east", "survival-world", "backup-import",
		"remote-job-import-request-00001", "remote-job-import-idempotency-01", "import")
	if validMinecraftRemoteJobEnqueueRequest(request) {
		t.Fatal("backup-import accepted without a state-machine authorization phase")
	}
	if validMinecraftRemoteJobResult(MinecraftRemoteJobStatus, "survival-world", MinecraftRemoteJobSucceeded,
		MinecraftRemoteJobResult{Code: "ok", ProfileID: "survival-world", ObservedAt: now, RuntimeState: "stopped", HealthState: "ready"}) {
		t.Fatal("status success accepted without a workload epoch")
	}
	if validMinecraftRemoteJobResult(MinecraftRemoteJobPreflight, "survival-world", MinecraftRemoteJobSucceeded,
		MinecraftRemoteJobResult{Code: "ok", ProfileID: "other-world", ObservedAt: now, Platform: "linux-amd64", SupportedJavaMajor: 21,
			AvailableMemoryMiB: 2048, AvailableDiskBytes: 1 << 30, HearthsideVersion: "1.2.3"}) {
		t.Fatal("preflight success accepted a mismatched profile")
	}
	if validMinecraftRemoteJobResult(MinecraftRemoteJobPreflight, "survival-world", MinecraftRemoteJobSucceeded,
		MinecraftRemoteJobResult{Code: "ok", ProfileID: "survival-world", ObservedAt: now, Platform: "linux-amd64", SupportedJavaMajor: 21,
			AvailableMemoryMiB: 2048, AvailableDiskBytes: 1 << 30, HearthsideVersion: strings.Repeat("x", 65)}) {
		t.Fatal("preflight success accepted an overlong Hearthside version")
	}
}

func TestMinecraftRemoteStartSelectedRequiresVerifiedPermitAndSurvivesPermitExpiryAfterEnqueue(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	issuedAt := time.Now().UTC().Truncate(time.Second)
	setupRemoteJobFixture(t, db, issuedAt, "runner-east", "survival-world", false)
	ownerID, err := db.GetOrCreateMinecraftOwnerID(ctx, "owner-one", issuedAt)
	if err != nil {
		t.Fatal(err)
	}

	placement, permit, signature, verified := authorizedRemoteStartForStoreTest(t, ownerID, "survival-world", "runner-east", issuedAt)
	storePlacementForRemoteJobTest(t, db, placement)
	request := remoteJobEnqueueRequest(issuedAt, "owner-one", "runner-east", "survival-world", string(MinecraftRemoteJobStartSelected),
		"remote-start-selected-request-01", "remote-start-selected-idempotency-01", "start-selected")
	request.PlacementRevision = placement.Revision
	request.WorkloadEpoch = placement.Epoch
	request.PlacementJobID = placement.JobID
	request.PlacementJobKind = placement.JobKind
	request.PlacementPhase = placement.Phase
	request.Permit = permit
	request.PermitSignature = signature
	request.VerifiedPermit = &verified
	if !validMinecraftRemoteJobEnqueueRequest(request) {
		t.Fatal("a signed, current, placement-bound start permit was rejected")
	}

	withoutVerification := request
	withoutVerification.VerifiedPermit = nil
	if validMinecraftRemoteJobEnqueueRequest(withoutVerification) {
		t.Fatal("start-selected accepted a permit with no cryptographic verification evidence")
	}
	changedSignature := request
	changedSignature.PermitSignature = signature[:len(signature)-1] + map[bool]string{true: "A", false: "B"}[signature[len(signature)-1] != 'A']
	if validMinecraftRemoteJobEnqueueRequest(changedSignature) {
		t.Fatal("start-selected accepted a signature different from the verified permit")
	}

	expiredRequest := request
	expiredRequest.RequestID = "remote-start-selected-expired-01"
	expiredRequest.RequestKey = "remote-start-selected-expired-key-01"
	expiredRequest.RequestDigest = placementRequestDigest("start-selected-expired")
	expiredRequest.Audit.RequestID = expiredRequest.RequestID
	if _, _, err := db.EnqueueMinecraftRemoteJob(ctx, expiredRequest, time.Unix(permit.ExpiresAtUnix, 0).UTC()); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("expired start permit enqueue error=%v; want conflict", err)
	}

	job, replay, err := db.EnqueueMinecraftRemoteJob(ctx, request, issuedAt.Add(time.Second))
	if err != nil || replay || job.Permit == nil || job.PermitSignature != signature {
		t.Fatalf("valid start-selected enqueue replay=%v job=%#v err=%v", replay, job, err)
	}
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateStoredMinecraftRemoteJobPlacement(ctx, tx, job); err != nil {
		tx.Rollback()
		t.Fatalf("stored start-selected placement failed validation: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
}

func authorizedRemoteStartForStoreTest(t *testing.T, ownerID, profileID, targetID string, now time.Time) (minecraftremote.Placement, minecraftremote.StartPermit, string, minecraftremote.VerifiedStartPermit) {
	t.Helper()
	placement, err := minecraftremote.NewLocalPlacement(ownerID, profileID, false)
	if err != nil {
		t.Fatal(err)
	}
	jobID := strings.Repeat("a", 32)
	advance := func(action minecraftremote.PlacementAction, evidence minecraftremote.PlacementEvidence) {
		t.Helper()
		if evidence.OwnerID == "" {
			evidence.OwnerID = placement.OwnerID
		}
		if evidence.ProfileID == "" {
			evidence.ProfileID = placement.ProfileID
		}
		if evidence.TargetID == "" {
			evidence.TargetID = placement.TargetID
		}
		if evidence.JobID == "" {
			evidence.JobID = placement.JobID
		}
		if evidence.Epoch == 0 {
			evidence.Epoch = placement.Epoch
		}
		updated, advanceErr := minecraftremote.AdvancePlacement(placement, action, evidence)
		if advanceErr != nil {
			t.Fatalf("advance placement action %q: %v", action, advanceErr)
		}
		placement = updated
	}
	advance(minecraftremote.ActionBeginOffload, minecraftremote.PlacementEvidence{
		TargetID: targetID, JobID: jobID, OwnerConfirmed: true,
	})
	advance(minecraftremote.ActionSourceStopped, minecraftremote.PlacementEvidence{SourceStopped: true, LocalStopped: true})
	backupID, backupDigest := strings.Repeat("b", 32), strings.Repeat("c", 64)
	targetProfileID := "target-" + strings.Repeat("1", 24)
	advance(minecraftremote.ActionBackupVerified, minecraftremote.PlacementEvidence{
		BackupVerified: true, BackupID: backupID, BackupSHA256: backupDigest, BackupBytes: 4096,
	})
	advance(minecraftremote.ActionTargetStaged, minecraftremote.PlacementEvidence{
		CandidateStaged: true, TargetReady: true, TargetProfileID: targetProfileID, RemoteStopped: true,
		BackupID: backupID, BackupSHA256: backupDigest, BackupBytes: 4096,
	})
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	permitID, err := minecraftremote.NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	permit, err := minecraftremote.NewStartPermit(ownerID, profileID, targetID, minecraftremote.LocationRemote, placement.JobID,
		placement.Epoch+1, now, now.Add(minecraftremote.MaxStartPermitLifetime), permitID, publicKey, targetProfileID)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := minecraftremote.SignStartPermit(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := minecraftremote.VerifyStartPermit(permit, signature, publicKey, minecraftremote.StartPermitExpectation{
		OwnerID: ownerID, ProfileID: profileID, TargetID: targetID, StartLocation: string(minecraftremote.LocationRemote),
		JobID: placement.JobID, Epoch: placement.Epoch + 1, TargetProfileID: targetProfileID,
	}, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	advance(minecraftremote.ActionAuthorizeTargetStart, minecraftremote.PlacementEvidence{
		OwnerConfirmed: true, LocalStopped: true, TargetReady: true, TargetProfileID: targetProfileID, RemoteStopped: true,
		Permit: &verified, Now: now.Add(time.Second),
		BackupID: backupID, BackupSHA256: backupDigest, BackupBytes: 4096,
	})
	return placement, permit, signature, verified
}

func setupRemoteJobFixture(t *testing.T, db *Store, now time.Time, runnerID, profileID string, running bool) {
	t.Helper()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	createTestMinecraftRunner(t, db, "owner-one", runnerID, now)
	ownerID, err := db.GetOrCreateMinecraftOwnerID(context.Background(), "owner-one", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateInitialMinecraftPlacement(context.Background(), MinecraftPlacementCreateRequest{
		OwnerSubject: "owner-one", OwnerID: ownerID, DeviceID: "owner-device", ProfileID: profileID,
		RequestID: "remote-job-initial-placement-request", RequestKey: "remote-job-initial-placement-idempotency",
		RequestDigest: placementRequestDigest("remote-job-initial-placement"), Running: running,
	}, now); err != nil {
		t.Fatal(err)
	}
}

func remoteJobEnqueueRequest(now time.Time, owner, runner, profile, kind, requestID, requestKey, digestLabel string) MinecraftRemoteJobEnqueueRequest {
	request := MinecraftRemoteJobEnqueueRequest{OwnerSubject: owner, DeviceID: "owner-device", RunnerID: runner, ProfileID: profile,
		Kind: MinecraftRemoteJobKind(kind), RequestID: requestID, RequestKey: requestKey,
		RequestDigest: placementRequestDigest(digestLabel), PlacementRevision: 1, WorkloadEpoch: 1, PlacementPhase: minecraftremote.PhaseIdle}
	request.Audit = AuditEvent{RequestID: requestID, ActorSubject: owner, DeviceID: request.DeviceID,
		Action: "minecraft.runner.job.enqueue", Target: runner, Result: "success"}
	return request
}

func runnerProof(runnerID, requestID string, signedAt time.Time) MinecraftRunnerNodeProof {
	return MinecraftRunnerNodeProof{RunnerID: runnerID, RequestID: requestID, SignedAt: signedAt.UTC().Truncate(time.Second)}
}

func storePlacementForRemoteJobTest(t *testing.T, db *Store, placement minecraftremote.Placement) {
	t.Helper()
	encoded, err := json.Marshal(placement)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(context.Background(), `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?
		WHERE owner_subject='owner-one' AND profile_id=?`, string(encoded), placement.Revision, placement.Epoch, placement.Phase,
		placement.ActiveLocation, placement.TargetID, placement.JobID, placement.JobKind, placement.ProfileID); err != nil {
		t.Fatal(err)
	}
}
