package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestEnqueueMinecraftRemoteReconciliationPromotesExpiredOfflineStopAtomically(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	initial, beginRequest := prepareMinecraftRemoteStopBegin(t, db, now)
	stop, err := db.BeginMinecraftRemoteStop(ctx, beginRequest, now)
	if err != nil {
		t.Fatal(err)
	}
	request := reconciliationEnqueueRequest(now, stop.PlacementJob.ResultPlacement, stop.RemoteJob,
		"remote-reconcile-idempotency-key-0001", "reconcile-owner-body-v1")
	queuedAt := time.Unix(stop.RemoteJob.StopPermit.ExpiresAtUnix, 0).UTC().Add(time.Second)
	queued, err := db.EnqueueMinecraftRemoteReconciliation(ctx, request, queuedAt)
	if err != nil || queued.Replayed || queued.RemoteJob.State != MinecraftRemoteJobQueued ||
		queued.RemoteJob.Kind != MinecraftRemoteJobStatus || queued.RemoteJob.PlacementPhase != minecraftremote.PhaseUncertain ||
		queued.RemoteJob.PlacementRevision != stop.PlacementJob.ResultingRevision+1 || queued.RemoteJob.WorkloadEpoch != stop.RemoteJob.WorkloadEpoch ||
		queued.RemoteJob.PlacementJobID != stop.RemoteJob.PlacementJobID {
		t.Fatalf("expired offline stop was not promoted and queued atomically: result=%#v err=%v", queued, err)
	}
	if queued.Placement.Phase != minecraftremote.PhaseUncertain || queued.Placement.Revision != queued.RemoteJob.PlacementRevision ||
		queued.Placement.ActiveLocation != minecraftremote.LocationRemote || queued.Placement.RuntimeState != minecraftremote.RuntimeUnknown ||
		queued.Placement.JobID != stop.RemoteJob.PlacementJobID || queued.Placement.PermitID == "" {
		t.Fatalf("owner promotion did not preserve the uncertainty fence: %#v", queued.Placement)
	}
	storedStop, err := db.GetMinecraftRemoteJob(ctx, "owner-one", initial.ProfileID, stop.RemoteJob.JobID)
	if err != nil || storedStop.State != MinecraftRemoteJobUncertain || storedStop.Result.Code != "lease_expired" {
		t.Fatalf("expired stop was not terminalized uncertain: job=%#v err=%v", storedStop, err)
	}
	var statusCount, markCount, auditCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs WHERE kind='status' AND placement_phase='uncertain'`).Scan(&statusCount); err != nil || statusCount != 1 {
		t.Fatalf("status job count=%d err=%v; want one", statusCount, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_placement_jobs WHERE action='mark-uncertain'`).Scan(&markCount); err != nil || markCount != 1 {
		t.Fatalf("uncertainty transition count=%d err=%v; want one", markCount, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.remote-stop.reconcile.request'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("request audit count=%d err=%v; want one", auditCount, err)
	}

	retry := request
	retry.RequestID = strings.Repeat("8", 32)
	retry.Audit.RequestID = retry.RequestID
	replayed, err := db.EnqueueMinecraftRemoteReconciliation(ctx, retry, queuedAt.Add(time.Second))
	if err != nil || !replayed.Replayed || replayed.RemoteJob.JobID != queued.RemoteJob.JobID || replayed.Placement.Revision != queued.Placement.Revision {
		t.Fatalf("same-key owner retry did not return original job and current placement: result=%#v err=%v", replayed, err)
	}
	changed := retry
	changed.RequestDigest = placementRequestDigest("reconcile-owner-body-changed")
	if _, err := db.EnqueueMinecraftRemoteReconciliation(ctx, changed, queuedAt.Add(2*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("reused idempotency key with changed body error=%v; want conflict", err)
	}
	secondKey := reconciliationEnqueueRequest(queuedAt, queued.Placement, stop.RemoteJob,
		"remote-reconcile-idempotency-key-0002", "reconcile-owner-body-second-key")
	if _, err := db.EnqueueMinecraftRemoteReconciliation(ctx, secondKey, queuedAt.Add(3*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("different owner key bypassed active reconciliation job: %v", err)
	}
}

func TestEnqueueMinecraftRemoteReconciliationRejectsLiveStopLease(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	initial, beginRequest := prepareMinecraftRemoteStopBegin(t, db, now)
	stop, err := db.BeginMinecraftRemoteStop(ctx, beginRequest, now)
	if err != nil {
		t.Fatal(err)
	}
	leaseID := strings.Repeat("9", 32)
	leaseExpiresAt := time.Unix(stop.RemoteJob.StopPermit.ExpiresAtUnix, 0).UTC().Add(time.Minute)
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_remote_jobs SET state='running',phase='stopping',attempt_count=1,lease_id=?,lease_expires_at=?,updated_at=? WHERE job_id=?`,
		leaseID, timestamp(leaseExpiresAt), timestamp(now), stop.RemoteJob.JobID); err != nil {
		t.Fatal(err)
	}
	request := reconciliationEnqueueRequest(now, stop.PlacementJob.ResultPlacement, stop.RemoteJob,
		"remote-reconcile-live-lease-idempotency-1", "reconcile-live-lease-body")
	queuedAt := time.Unix(stop.RemoteJob.StopPermit.ExpiresAtUnix, 0).UTC().Add(time.Second)
	if _, err := db.EnqueueMinecraftRemoteReconciliation(ctx, request, queuedAt); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("live expired-permit stop lease promotion error=%v; want conflict", err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, "owner-one", initial.ProfileID)
	if err != nil || placement.Phase != minecraftremote.PhaseStoppingTarget || placement.Revision != stop.PlacementJob.ResultingRevision {
		t.Fatalf("live stop lease did not preserve stopping fence: placement=%#v err=%v", placement, err)
	}
	var statusCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_remote_jobs WHERE kind='status'`).Scan(&statusCount); err != nil || statusCount != 0 {
		t.Fatalf("status job was queued despite live stop lease: count=%d err=%v", statusCount, err)
	}
}

func TestCompleteMinecraftRemoteReconciliationLeavesNonDecisiveTargetUnresolved(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	_, _, statusJob, lease := prepareMinecraftRemoteReconciliationJob(t, db, now)
	completedAt := statusJob.CreatedAt.Add(time.Second)
	result := MinecraftRemoteJobResult{Code: "ok", RuntimeState: "unknown", HealthState: "unknown",
		ProfileID: statusJob.ProfileID, WorkloadEpoch: statusJob.WorkloadEpoch,
		ObservedAt: completedAt.In(time.FixedZone("UTC+05:30", 5*60*60+30*60))}
	canonicalResult := result
	canonicalResult.ObservedAt = completedAt.UTC()
	completed, err := db.CompleteMinecraftRemoteReconciliation(ctx, MinecraftRemoteReconciliationCompletionRequest{
		Proof: runnerProof(statusJob.RunnerID, strings.Repeat("a", 32), completedAt), JobID: statusJob.JobID, LeaseID: lease.LeaseID, Result: result,
	}, completedAt)
	if err != nil || completed.Replayed || completed.RemoteJob.State != MinecraftRemoteJobSucceeded ||
		completed.RemoteJob.Result != canonicalResult || completed.Placement.Phase != minecraftremote.PhaseUncertain {
		t.Fatalf("non-decisive signed result changed placement or did not finish status: result=%#v err=%v", completed, err)
	}
	if completed.RemoteJob.LeaseID != "" || !completed.RemoteJob.LeaseExpiresAt.IsZero() {
		t.Fatalf("terminal reconciliation job retained a live lease: %#v", completed.RemoteJob)
	}
	var auditResult string
	if err := db.db.QueryRowContext(ctx, `SELECT result FROM audit_events WHERE request_id=? AND action='minecraft.placement.remote-stop.reconcile'`, strings.Repeat("a", 32)).Scan(&auditResult); err != nil || auditResult != "unresolved" {
		t.Fatalf("non-decisive result audit=%q err=%v; want fixed unresolved label", auditResult, err)
	}
	replay, err := db.CompleteMinecraftRemoteReconciliation(ctx, MinecraftRemoteReconciliationCompletionRequest{
		Proof: runnerProof(statusJob.RunnerID, strings.Repeat("b", 32), completedAt.Add(time.Second)), JobID: statusJob.JobID,
		LeaseID: lease.LeaseID, Result: result,
	}, completedAt.Add(time.Second))
	if err != nil || !replay.Replayed || replay.RemoteJob.JobID != statusJob.JobID || replay.Placement.Revision != completed.Placement.Revision {
		t.Fatalf("exact signed result replay failed: result=%#v err=%v", replay, err)
	}
	wrongLease, err := db.CompleteMinecraftRemoteReconciliation(ctx, MinecraftRemoteReconciliationCompletionRequest{
		Proof: runnerProof(statusJob.RunnerID, strings.Repeat("c", 32), completedAt.Add(time.Second)), JobID: statusJob.JobID,
		LeaseID: strings.Repeat("9", 32), Result: result,
	}, completedAt.Add(time.Second))
	if err == nil || wrongLease.Replayed {
		t.Fatalf("terminal result replay accepted a different lease: result=%#v err=%v", wrongLease, err)
	}
	conflicting := result
	conflicting.RuntimeState = "stopped"
	if _, err := db.CompleteMinecraftRemoteReconciliation(ctx, MinecraftRemoteReconciliationCompletionRequest{
		Proof: runnerProof(statusJob.RunnerID, strings.Repeat("f", 32), completedAt.Add(2*time.Second)), JobID: statusJob.JobID,
		LeaseID: lease.LeaseID, Result: conflicting,
	}, completedAt.Add(2*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("different terminal status result replay error=%v; want conflict", err)
	}
	if _, err := db.UpdateMinecraftRemoteJob(ctx, MinecraftRemoteJobUpdateRequest{
		Proof: runnerProof(statusJob.RunnerID, strings.Repeat("0", 32), completedAt.Add(3*time.Second)), JobID: statusJob.JobID,
		LeaseID: lease.LeaseID, State: MinecraftRemoteJobSucceeded, Phase: MinecraftRemoteJobPhaseCompleted, Progress: 100, Result: result,
	}, completedAt.Add(3*time.Second)); !errors.Is(err, ErrMinecraftRemoteJobConflict) {
		t.Fatalf("generic update bypassed reconciliation completion: %v", err)
	}
}

func TestMinecraftRemoteReconciliationTerminalProofMigrationRollbackAndReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	if _, err := db.RecordAudit(ctx, AuditEvent{RequestID: "migration-preserves-audit-0001", ActorSubject: "owner-one",
		Action: "migration.fixture", Target: "homeos", Result: "denied"}); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TABLE minecraft_remote_reconciliation_terminals;
		DELETE FROM schema_migrations WHERE version>42;
		INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(42,'2026-11-27T00:00:00.000000000Z');
		CREATE TRIGGER reject_schema_51 BEFORE INSERT ON schema_migrations WHEN NEW.version=51
		BEGIN SELECT RAISE(ABORT, 'forced migration rollback'); END;`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if migrated, err := Open(ctx, path); err == nil {
		migrated.Close()
		t.Fatal("schema migration unexpectedly ignored an injected migration failure")
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var version, proofTableCount int
	if err := raw.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 42 {
		raw.Close()
		t.Fatalf("failed schema migration changed version to %d: %v", version, err)
	}
	if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='minecraft_remote_reconciliation_terminals'`).Scan(&proofTableCount); err != nil || proofTableCount != 0 {
		raw.Close()
		t.Fatalf("failed schema migration left its table behind: count=%d err=%v", proofTableCount, err)
	}
	if _, err := raw.ExecContext(ctx, `DROP TRIGGER reject_schema_51`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen and apply schema migrations: %v", err)
	}
	if err := reopened.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		reopened.Close()
		t.Fatalf("reopened schema version=%d err=%v", version, err)
	}
	if err := reopened.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='minecraft_remote_reconciliation_terminals'`).Scan(&proofTableCount); err != nil || proofTableCount != 1 {
		reopened.Close()
		t.Fatalf("terminal proof table after migration count=%d err=%v", proofTableCount, err)
	}
	var preservedAuditCount int
	if err := reopened.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE request_id='migration-preserves-audit-0001' AND result='denied'`).Scan(&preservedAuditCount); err != nil || preservedAuditCount != 1 {
		reopened.Close()
		t.Fatalf("schema migration did not preserve audit history: count=%d err=%v", preservedAuditCount, err)
	}
	if _, err := reopened.RecordAudit(ctx, AuditEvent{RequestID: "migration-unresolved-audit-0001", ActorSubject: "owner-one",
		Action: "minecraft.placement.remote-stop.reconcile", Target: "survival-world", Result: "unresolved"}); err != nil {
		reopened.Close()
		t.Fatalf("schema migration did not allow fixed unresolved audit result: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen current schema database: %v", err)
	}
	defer again.Close()
	if err := again.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version changed on second reopen: version=%d err=%v", version, err)
	}
}

func TestCompleteMinecraftRemoteReconciliationRequiresFreshLocalStoppedProof(t *testing.T) {
	for _, test := range []struct {
		name     string
		result   MinecraftRemoteJobResult
		local    MinecraftRemoteReconciliationLocalEvidence
		localAge time.Duration
		want     minecraftremote.RuntimeState
		wantIdle bool
	}{
		{name: "stopped target resolves stopped local", result: MinecraftRemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unknown"},
			local: MinecraftRemoteReconciliationLocalEvidence{RuntimeState: "stopped", SystemdActiveState: "inactive", CgroupVerified: true}, want: minecraftremote.RuntimeStopped, wantIdle: true},
		{name: "failed target service still proven stopped", result: MinecraftRemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unready"},
			local: MinecraftRemoteReconciliationLocalEvidence{RuntimeState: "stopped", SystemdActiveState: "failed", CgroupVerified: true}, want: minecraftremote.RuntimeStopped, wantIdle: true},
		{name: "ready running status does not prove candidate identity", result: MinecraftRemoteJobResult{Code: "ok", RuntimeState: "running", HealthState: "ready"},
			local: MinecraftRemoteReconciliationLocalEvidence{RuntimeState: "stopped", SystemdActiveState: "inactive", CgroupVerified: true}},
		{name: "java process in local cgroup", result: MinecraftRemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unknown"},
			local: MinecraftRemoteReconciliationLocalEvidence{RuntimeState: "stopped", SystemdActiveState: "inactive", CgroupVerified: true, JavaProcessInUnit: true}},
		{name: "unverified cgroup", result: MinecraftRemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unknown"},
			local: MinecraftRemoteReconciliationLocalEvidence{RuntimeState: "stopped", SystemdActiveState: "inactive", JavaProcessInUnit: false}},
		{name: "stale local observation", result: MinecraftRemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unknown"},
			local: MinecraftRemoteReconciliationLocalEvidence{RuntimeState: "stopped", SystemdActiveState: "inactive", CgroupVerified: true}, localAge: 31 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			db := openWorkerTestStore(t)
			defer db.Close()
			now := time.Now().UTC().Truncate(time.Second)
			_, _, statusJob, lease := prepareMinecraftRemoteReconciliationJob(t, db, now)
			completedAt := statusJob.CreatedAt.Add(time.Second)
			test.result.ProfileID, test.result.WorkloadEpoch, test.result.ObservedAt = statusJob.ProfileID, statusJob.WorkloadEpoch, completedAt
			test.local.ProfileID, test.local.ObservedAt = statusJob.ProfileID, completedAt.Add(-test.localAge)
			completed, err := db.CompleteMinecraftRemoteReconciliation(ctx, MinecraftRemoteReconciliationCompletionRequest{
				Proof: runnerProof(statusJob.RunnerID, strings.Repeat("e", 32), completedAt), JobID: statusJob.JobID, LeaseID: lease.LeaseID,
				Result: test.result, LocalEvidence: &test.local,
			}, completedAt)
			if err != nil {
				t.Fatal(err)
			}
			if test.wantIdle {
				if completed.Placement.Phase != minecraftremote.PhaseIdle || completed.Placement.ActiveLocation != minecraftremote.LocationRemote ||
					completed.Placement.RuntimeState != test.want || completed.Placement.JobID != "" || completed.Placement.PermitID != "" {
					t.Fatalf("decisive target and local proof did not resolve placement: %#v", completed.Placement)
				}
			} else if completed.Placement.Phase != minecraftremote.PhaseUncertain || completed.Placement.RuntimeState != minecraftremote.RuntimeUnknown ||
				completed.Placement.JobID != statusJob.PlacementJobID || completed.Placement.PermitID == "" {
				t.Fatalf("invalid local evidence released uncertainty fence: %#v", completed.Placement)
			}
		})
	}
}

func TestCompleteMinecraftRemoteReconciliationStaleTargetObservationRemainsUnresolved(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	_, _, statusJob, lease := prepareMinecraftRemoteReconciliationJob(t, db, now)
	completedAt := statusJob.CreatedAt.Add(time.Second)
	stale := MinecraftRemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unknown", ProfileID: statusJob.ProfileID,
		WorkloadEpoch: statusJob.WorkloadEpoch, ObservedAt: completedAt.Add(-minecraftRemoteReconciliationFreshness - time.Second)}
	local := MinecraftRemoteReconciliationLocalEvidence{ProfileID: statusJob.ProfileID, RuntimeState: "stopped", ObservedAt: completedAt,
		SystemdActiveState: "inactive", CgroupVerified: true}
	completed, err := db.CompleteMinecraftRemoteReconciliation(ctx, MinecraftRemoteReconciliationCompletionRequest{
		Proof: runnerProof(statusJob.RunnerID, strings.Repeat("f", 32), completedAt), JobID: statusJob.JobID, LeaseID: lease.LeaseID,
		Result: stale, LocalEvidence: &local,
	}, completedAt)
	if err != nil || completed.Placement.Phase != minecraftremote.PhaseUncertain || completed.Placement.RuntimeState != minecraftremote.RuntimeUnknown {
		t.Fatalf("stale signed target observation changed placement: result=%#v err=%v", completed, err)
	}
}

func TestCompleteMinecraftRemoteReconciliationDoesNotEchoTargetProfileFromPlacement(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	_, _, statusJob, lease := prepareMinecraftRemoteReconciliationJob(t, db, now)
	placement, err := db.GetMinecraftPlacement(ctx, "owner-one", statusJob.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	placement.TargetProfileID = "target-0123456789abcdef01234567"
	encoded, err := json.Marshal(placement)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=? WHERE owner_subject=? AND profile_id=?`,
		string(encoded), "owner-one", statusJob.ProfileID); err != nil {
		t.Fatal(err)
	}
	completedAt := statusJob.CreatedAt.Add(time.Second)
	local := MinecraftRemoteReconciliationLocalEvidence{ProfileID: statusJob.ProfileID, RuntimeState: "stopped", ObservedAt: completedAt,
		SystemdActiveState: "inactive", CgroupVerified: true}
	completed, err := db.CompleteMinecraftRemoteReconciliation(ctx, MinecraftRemoteReconciliationCompletionRequest{
		Proof: runnerProof(statusJob.RunnerID, strings.Repeat("a", 32), completedAt), JobID: statusJob.JobID, LeaseID: lease.LeaseID,
		Result: MinecraftRemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unknown", ProfileID: statusJob.ProfileID,
			WorkloadEpoch: statusJob.WorkloadEpoch, ObservedAt: completedAt},
		LocalEvidence: &local,
	}, completedAt)
	if err != nil {
		t.Fatal(err)
	}
	if completed.Placement.Phase != minecraftremote.PhaseUncertain || completed.Placement.RuntimeState != minecraftremote.RuntimeUnknown ||
		completed.Placement.TargetProfileID != placement.TargetProfileID || completed.RemoteJob.State != MinecraftRemoteJobSucceeded {
		t.Fatalf("generic status incorrectly proved target candidate identity: completion=%#v", completed)
	}
}

func reconciliationEnqueueRequest(now time.Time, current minecraftremote.Placement, stop MinecraftRemoteJob,
	requestKey, digestLabel string) MinecraftRemoteReconciliationEnqueueRequest {
	requestID := "remote-reconciliation-owner-request-0001"
	return MinecraftRemoteReconciliationEnqueueRequest{
		OwnerSubject: "owner-one", DeviceID: "owner-device", RunnerID: stop.RunnerID, ProfileID: current.ProfileID,
		RequestID: requestID, RequestKey: requestKey, RequestDigest: placementRequestDigest(digestLabel),
		ExpectedRevision: current.Revision, ExpectedEpoch: current.Epoch, PlacementJobID: current.JobID,
		Audit: AuditEvent{RequestID: requestID, ActorSubject: "owner-one", DeviceID: "owner-device",
			Action: "minecraft.placement.remote-stop.reconcile.request", Target: current.ProfileID, Result: "success"},
	}
}

func prepareMinecraftRemoteReconciliationJob(t *testing.T, db *Store, now time.Time) (MinecraftRemoteStopBeginResult,
	MinecraftRemoteReconciliationEnqueueResult, MinecraftRemoteJob, MinecraftRemoteJob) {
	t.Helper()
	ctx := context.Background()
	_, beginRequest := prepareMinecraftRemoteStopBegin(t, db, now)
	stop, err := db.BeginMinecraftRemoteStop(ctx, beginRequest, now)
	if err != nil {
		t.Fatal(err)
	}
	leaseID := strings.Repeat("1", 32)
	leaseExpiresAt := now.Add(MinecraftRemoteJobLeaseLifetime)
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_remote_jobs SET state='running',phase='stopping',attempt_count=1,lease_id=?,lease_expires_at=?,updated_at=? WHERE job_id=?`,
		leaseID, timestamp(leaseExpiresAt), timestamp(now), stop.RemoteJob.JobID); err != nil {
		t.Fatal(err)
	}
	promoteAt := leaseExpiresAt.Add(time.Second)
	if _, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof(stop.RemoteJob.RunnerID, strings.Repeat("2", 32), promoteAt), promoteAt); err != nil || found {
		t.Fatalf("expired stop promotion claim found=%v err=%v", found, err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, "owner-one", stop.RemoteJob.ProfileID)
	if err != nil || placement.Phase != minecraftremote.PhaseUncertain {
		t.Fatalf("failed to prepare uncertain remote stop: placement=%#v err=%v", placement, err)
	}
	ownerRequest := reconciliationEnqueueRequest(promoteAt, placement, stop.RemoteJob,
		"remote-reconciliation-status-idempotency-0001", "remote-reconciliation-status-body")
	queued, err := db.EnqueueMinecraftRemoteReconciliation(ctx, ownerRequest, promoteAt)
	if err != nil {
		t.Fatalf("queue reconciliation status job: %v", err)
	}
	claimAt := promoteAt.Add(time.Second)
	lease, found, err := db.LeaseMinecraftRemoteJob(ctx, runnerProof(stop.RemoteJob.RunnerID, strings.Repeat("3", 32), claimAt), claimAt)
	if err != nil || !found || lease.JobID != queued.RemoteJob.JobID || lease.Kind != MinecraftRemoteJobStatus {
		t.Fatalf("claim reconciliation status job found=%v job=%#v err=%v", found, lease, err)
	}
	return stop, queued, queued.RemoteJob, lease
}
