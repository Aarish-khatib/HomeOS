package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestMinecraftPlacementSchemaV38MigrationFromV37(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db := openWorkerTestStoreAt(t, path)
	if _, err := db.db.ExecContext(ctx, `DROP TABLE minecraft_remote_jobs;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_epoch;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_health_state;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_runtime_state;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_reported_profile_id;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN capabilities_json;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN hearthside_version;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN platform;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN runner_version;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_observed_at;
		ALTER TABLE homeos_minecraft_runners DROP COLUMN last_heartbeat_at;
		DROP TABLE minecraft_placement_jobs;
		DROP TABLE homeos_minecraft_placements;
		DROP INDEX household_users_minecraft_owner_id_idx;
		ALTER TABLE household_users DROP COLUMN minecraft_owner_id;
		DELETE FROM schema_migrations WHERE version>37;
		INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(37,'2026-11-27T00:00:00.000000000Z');`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open version-37 database: %v", err)
	}
	defer migrated.Close()
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version = %d, %v; want %d", version, err, schemaVersion)
	}
	for _, name := range []string{"homeos_minecraft_placements", "minecraft_placement_jobs"} {
		var count int
		if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&count); err != nil || count != 1 {
			t.Fatalf("migration table %q count=%d err=%v", name, count, err)
		}
	}
	columns, err := migrated.db.QueryContext(ctx, `PRAGMA table_info(household_users)`)
	if err != nil {
		t.Fatal(err)
	}
	hasOwnerID := false
	for columns.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := columns.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			columns.Close()
			t.Fatal(err)
		}
		hasOwnerID = hasOwnerID || name == "minecraft_owner_id"
	}
	if err := columns.Err(); err != nil {
		columns.Close()
		t.Fatal(err)
	}
	if err := columns.Close(); err != nil {
		t.Fatal(err)
	}
	if !hasOwnerID {
		t.Fatal("schema 38 migration did not add the opaque owner ID column")
	}
}

func TestCreateInitialMinecraftPlacementIsOwnerBoundAndIdempotent(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	now := time.Now().UTC().Truncate(time.Second)
	ownerID, err := db.GetOrCreateMinecraftOwnerID(ctx, "owner-one", now)
	if err != nil || ownerID == "owner-one" || len(ownerID) != 32 {
		t.Fatalf("owner protocol identity = %q err=%v", ownerID, err)
	}
	ownerIDAgain, err := db.GetOrCreateMinecraftOwnerID(ctx, "owner-one", now.Add(time.Second))
	if err != nil || ownerIDAgain != ownerID {
		t.Fatalf("owner protocol identity changed: first=%q second=%q err=%v", ownerID, ownerIDAgain, err)
	}
	otherOwnerID, err := db.GetOrCreateMinecraftOwnerID(ctx, "owner-two", now)
	if err != nil || otherOwnerID == ownerID || otherOwnerID == "owner-two" {
		t.Fatalf("other owner's protocol identity is not distinct: %q err=%v", otherOwnerID, err)
	}
	request := MinecraftPlacementCreateRequest{
		OwnerSubject: "owner-one", OwnerID: ownerID, DeviceID: "owner-device", ProfileID: "survival-world",
		RequestID: "placement-create-req-0001", RequestKey: "placement-create-idempotency-0001",
		RequestDigest: placementRequestDigest("create-initial"), Running: true,
	}
	created, replay, err := db.CreateInitialMinecraftPlacement(ctx, request, now)
	if err != nil || replay {
		t.Fatalf("create initial placement replay=%v err=%v", replay, err)
	}
	if created.State != "succeeded" || created.Action != "create-initial" || created.ResultPlacement.ProfileID != request.ProfileID ||
		created.ResultPlacement.OwnerID != ownerID || created.ResultPlacement.OwnerID == request.OwnerSubject ||
		created.ResultPlacement.RuntimeState != minecraftremote.RuntimeRunning || created.ResultPlacement.Revision != 1 || created.ResultPlacement.Epoch != 1 {
		t.Fatalf("unexpected initial placement result: %#v", created)
	}
	replayRequest := request
	replayRequest.RequestID = "placement-create-req-fresh-0002"
	retried, replay, err := db.CreateInitialMinecraftPlacement(ctx, replayRequest, now.Add(time.Second))
	if err != nil || !replay || retried.ID != created.ID || retried.RequestID != created.RequestID || retried.ResultPlacement != created.ResultPlacement {
		t.Fatalf("create retry replay=%v result=%#v err=%v", replay, retried, err)
	}
	if _, err := db.GetMinecraftPlacement(ctx, "owner-one", request.ProfileID); err != nil {
		t.Fatalf("owner could not read placement: %v", err)
	}
	if _, err := db.GetMinecraftPlacement(ctx, "owner-two", request.ProfileID); !errors.Is(err, ErrMinecraftPlacementNotFound) {
		t.Fatalf("other owner read result = %v", err)
	}
	changed := request
	changed.RequestDigest = placementRequestDigest("different-create-request")
	if _, _, err := db.CreateInitialMinecraftPlacement(ctx, changed, now.Add(2*time.Second)); !errors.Is(err, ErrMinecraftPlacementConflict) {
		t.Fatalf("changed-digest create replay error = %v", err)
	}
	newKey := request
	newKey.RequestKey = "placement-create-idempotency-0002"
	newKey.RequestID = "placement-create-req-0002"
	newKey.RequestDigest = placementRequestDigest("second-initial-create")
	if _, _, err := db.CreateInitialMinecraftPlacement(ctx, newKey, now.Add(3*time.Second)); !errors.Is(err, ErrMinecraftPlacementConflict) {
		t.Fatalf("second initial placement error = %v", err)
	}
	if _, err := db.GetMinecraftPlacement(ctx, "owner-one", "bad/Profile"); !errors.Is(err, ErrMinecraftPlacementUnavailable) {
		t.Fatalf("invalid profile lookup error = %v", err)
	}
	if _, err := db.GetMinecraftPlacementJob(ctx, "owner-one", request.ProfileID, strings.Repeat("0", 32)); !errors.Is(err, ErrMinecraftPlacementNotFound) {
		t.Fatalf("missing job lookup error = %v", err)
	}
}

func TestMinecraftPlacementTransitionCASIdempotencyAndSnapshotReplay(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	now := time.Now().UTC().Truncate(time.Second)
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	_, err := createInitialPlacementForTest(t, db, now, false)
	if err != nil {
		t.Fatal(err)
	}
	current, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	begin := placementTransitionRequest(current, minecraftremote.ActionBeginOffload, "offload-transition-key-0001", "offload-transition-request-0001", "begin-offload")
	first, replay, err := db.AdvanceMinecraftPlacement(ctx, begin, now)
	if err != nil || replay {
		t.Fatalf("begin offload replay=%v err=%v", replay, err)
	}
	if first.State != "active" || first.ResultPlacement.Phase != minecraftremote.PhaseStoppingSource || first.WorkflowID != first.PlacementJobID ||
		first.PriorWorkloadEpoch != 1 || first.WorkloadEpoch != 1 || first.ResultingRevision != 2 {
		t.Fatalf("begin offload job is incomplete: %#v", first)
	}
	// Advance the placement after the first request. An idempotent retry must
	// still return the exact revision-2 snapshot for the original request.
	current = first.ResultPlacement
	stopSource := placementTransitionRequest(current, minecraftremote.ActionSourceStopped, "offload-source-stopped-key-0001", "offload-source-stopped-req-0001", "source-stopped")
	stopSource.Evidence.SourceStopped = true
	stopSource.Evidence.LocalStopped = true
	second, replay, err := db.AdvanceMinecraftPlacement(ctx, stopSource, now.Add(time.Second))
	if err != nil || replay || second.ResultPlacement.Phase != minecraftremote.PhaseSnapshotting {
		t.Fatalf("source stopped replay=%v job=%#v err=%v", replay, second, err)
	}
	retried, replay, err := db.AdvanceMinecraftPlacement(ctx, begin, now.Add(2*time.Second))
	if err != nil || !replay || retried.ID != first.ID || retried.ResultPlacement.Revision != 2 || retried.ResultPlacement.Phase != minecraftremote.PhaseStoppingSource {
		t.Fatalf("old transition replay=%v snapshot=%#v err=%v", replay, retried, err)
	}
	freshRequestIDReplay := begin
	freshRequestIDReplay.RequestID = "offload-transition-request-replay-0001"
	freshRequestReplayJob, replay, err := db.AdvanceMinecraftPlacement(ctx, freshRequestIDReplay, now.Add(2*time.Second))
	if err != nil || !replay || freshRequestReplayJob.ID != first.ID || freshRequestReplayJob.RequestID != begin.RequestID {
		t.Fatalf("transition replay with new request ID=%v job=%#v err=%v", replay, freshRequestReplayJob, err)
	}
	changedDigest := begin
	changedDigest.RequestDigest = placementRequestDigest("modified-begin-offload")
	if _, _, err := db.AdvanceMinecraftPlacement(ctx, changedDigest, now.Add(2*time.Second)); !errors.Is(err, ErrMinecraftPlacementConflict) {
		t.Fatalf("changed-digest retry error = %v", err)
	}
	stale := placementTransitionRequest(first.ResultPlacement, minecraftremote.ActionSourceStopped, "stale-placement-key-0000001", "stale-placement-req-00000001", "stale")
	stale.Evidence.SourceStopped = true
	stale.Evidence.LocalStopped = true
	if _, _, err := db.AdvanceMinecraftPlacement(ctx, stale, now.Add(3*time.Second)); !errors.Is(err, ErrMinecraftPlacementConflict) {
		t.Fatalf("stale compare-and-swap error = %v", err)
	}
	job, err := db.GetMinecraftPlacementJob(ctx, "owner-one", "survival-world", first.ID)
	if err != nil || job.ResultPlacement.Revision != 2 || job.Action != string(minecraftremote.ActionBeginOffload) {
		t.Fatalf("owner-scoped transition lookup = %#v err=%v", job, err)
	}
	history, err := db.ListMinecraftPlacementJobs(ctx, "owner-one", "survival-world", 10)
	if err != nil || len(history) != 3 || history[0].ID != second.ID {
		t.Fatalf("transition history len=%d err=%v first=%#v", len(history), err, history)
	}
	var audits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.transition'`).Scan(&audits); err != nil || audits != 2 {
		t.Fatalf("audit count after two transitions plus replay = %d, %v; want 2", audits, err)
	}
}

func TestLookupMinecraftPlacementTransitionReturnsCurrentAndExactReplay(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	now := time.Now().UTC().Truncate(time.Second)
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	if _, err := createInitialPlacementForTest(t, db, now, false); err != nil {
		t.Fatal(err)
	}
	current, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	beginRequest := placementTransitionRequest(current, minecraftremote.ActionBeginOffload,
		"lookup-backup-begin-key-000001", "lookup-backup-begin-request-001", "lookup-backup-begin")
	begin, _, err := db.AdvanceMinecraftPlacement(ctx, beginRequest, now)
	if err != nil {
		t.Fatal(err)
	}
	stopRequest := placementTransitionRequest(begin.ResultPlacement, minecraftremote.ActionSourceStopped,
		"lookup-backup-stop-key-0000001", "lookup-backup-stop-request-0001", "lookup-backup-stop")
	stopRequest.Evidence.SourceStopped = true
	stopRequest.Evidence.LocalStopped = true
	stopped, _, err := db.AdvanceMinecraftPlacement(ctx, stopRequest, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	backupRequest := placementTransitionRequest(stopped.ResultPlacement, minecraftremote.ActionBackupVerified,
		"lookup-backup-verified-key-01", "lookup-backup-verified-request-1", "lookup-backup-verified")
	backupRequest.Evidence.BackupVerified = true
	backupRequest.Evidence.BackupID = strings.Repeat("b", 32)
	backupRequest.Evidence.BackupSHA256 = strings.Repeat("c", 64)
	backupRequest.Evidence.BackupBytes = 4096
	observed, existing, replay, err := db.LookupMinecraftPlacementTransition(ctx, backupRequest, now.Add(2*time.Second))
	if err != nil || replay || existing.ID != "" || observed != stopped.ResultPlacement {
		t.Fatalf("lookup before commit replay=%v job=%#v placement=%#v err=%v", replay, existing, observed, err)
	}
	committed, replay, err := db.AdvanceMinecraftPlacement(ctx, backupRequest, now.Add(2*time.Second))
	if err != nil || replay || committed.Action != string(minecraftremote.ActionBackupVerified) ||
		committed.ResultPlacement.Phase != minecraftremote.PhaseStagingTarget {
		t.Fatalf("backup transition replay=%v job=%#v err=%v", replay, committed, err)
	}
	observed, replayed, replay, err := db.LookupMinecraftPlacementTransition(ctx, backupRequest, now.Add(3*time.Second))
	if err != nil || !replay || replayed.ID != committed.ID || replayed.ResultPlacement != committed.ResultPlacement ||
		observed != committed.ResultPlacement {
		t.Fatalf("lookup after commit replay=%v saved=%#v current=%#v err=%v", replay, replayed, observed, err)
	}
	changed := backupRequest
	changed.RequestDigest = placementRequestDigest("different-placement-backup-request")
	if _, _, _, err := db.LookupMinecraftPlacementTransition(ctx, changed, now.Add(4*time.Second)); !errors.Is(err, ErrMinecraftPlacementConflict) {
		t.Fatalf("changed digest replay error = %v", err)
	}
}

func TestMinecraftPlacementUncertainAndReconciliationAreDurable(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	now := time.Now().UTC().Truncate(time.Second)
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	createInitialPlacementForTest(t, db, now, false)
	current, _ := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	begin, _, err := db.AdvanceMinecraftPlacement(ctx, placementTransitionRequest(current, minecraftremote.ActionBeginOffload,
		"uncertain-begin-key-000000001", "uncertain-begin-request-000001", "uncertain-begin"), now)
	if err != nil {
		t.Fatal(err)
	}
	current = begin.ResultPlacement
	mark := placementTransitionRequest(current, minecraftremote.ActionMarkUncertain, "uncertain-mark-key-000000001", "uncertain-mark-request-000001", "uncertain-mark")
	uncertain, replay, err := db.AdvanceMinecraftPlacement(ctx, mark, now.Add(time.Second))
	if err != nil || replay || uncertain.State != "uncertain" || uncertain.ResultPlacement.Phase != minecraftremote.PhaseUncertain {
		t.Fatalf("uncertain transition replay=%v job=%#v err=%v", replay, uncertain, err)
	}
	stored, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil || stored.Phase != minecraftremote.PhaseUncertain {
		t.Fatalf("uncertain placement read = %#v err=%v", stored, err)
	}
	reconcile := placementTransitionRequest(stored, minecraftremote.ActionReconcileLocalStopped,
		"uncertain-reconcile-key-00001", "uncertain-reconcile-request-001", "uncertain-reconcile")
	reconcile.Evidence.LocalStopped = true
	reconcile.Evidence.RemoteStopped = true
	reconcile.NodeProof = &MinecraftPlacementNodeProof{RunnerID: "runner-east", RequestID: strings.Repeat("a", 32), SignedAt: now.Add(2 * time.Second)}
	reconciled, replay, err := db.AdvanceMinecraftPlacement(ctx, reconcile, now.Add(2*time.Second))
	if err != nil || replay || reconciled.State != "reconciled" || reconciled.ResultPlacement.Phase != minecraftremote.PhaseIdle ||
		reconciled.ResultPlacement.ActiveLocation != minecraftremote.LocationLocal {
		t.Fatalf("reconciliation replay=%v job=%#v err=%v", replay, reconciled, err)
	}
	var nonceCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id='runner-east' AND request_id=?`, strings.Repeat("a", 32)).Scan(&nonceCount); err != nil || nonceCount != 1 {
		t.Fatalf("reconciliation nonce count=%d err=%v", nonceCount, err)
	}
	job, err := db.GetMinecraftPlacementJob(ctx, "owner-one", "survival-world", reconciled.ID)
	if err != nil || job.State != "reconciled" || job.PriorWorkloadEpoch != 1 || job.WorkloadEpoch != 1 {
		t.Fatalf("reconciled job query = %#v err=%v", job, err)
	}
}

func TestMinecraftRemoteStopJobPersistsBothWorkloadEpochs(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	now := time.Now().UTC().Truncate(time.Second)
	initial, err := createInitialPlacementForTest(t, db, now, true)
	if err != nil {
		t.Fatal(err)
	}
	remotePlacement := minecraftremote.Placement{
		OwnerID: initial.ResultPlacement.OwnerID, ProfileID: "survival-world", ActiveLocation: minecraftremote.LocationRemote,
		TargetID: "runner-east", RuntimeState: minecraftremote.RuntimeRunning, Phase: minecraftremote.PhaseIdle,
		Epoch: 5, Revision: 8,
	}
	if err := minecraftremote.ValidatePlacement(remotePlacement); err != nil {
		t.Fatalf("remote stop fixture is invalid: %v", err)
	}
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	encoded, err := json.Marshal(remotePlacement)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?
		WHERE owner_subject='owner-one' AND profile_id='survival-world'`, string(encoded), remotePlacement.Revision, remotePlacement.Epoch,
		remotePlacement.Phase, remotePlacement.ActiveLocation, remotePlacement.TargetID, remotePlacement.JobID, remotePlacement.JobKind); err != nil {
		t.Fatal(err)
	}
	request := placementTransitionRequest(remotePlacement, minecraftremote.ActionBeginRemoteStop,
		"remote-stop-epoch-idempotency-0001", "remote-stop-epoch-request-0001", "remote-stop-epoch")
	request.Evidence.OwnerConfirmed = true
	request.Evidence.LocalStopped = true
	request.Evidence.JobID = strings.Repeat("e", 32)
	_, _, verifiedStopPermit := signTestRemoteStopPermit(t, now.Add(time.Second), remotePlacement.OwnerID, remotePlacement.TargetID,
		remotePlacement.ProfileID, request.Evidence.JobID, remotePlacement.Epoch+1)
	request.Evidence.StopPermit = &verifiedStopPermit
	job, replay, err := db.AdvanceMinecraftPlacement(ctx, request, now.Add(time.Second))
	if err != nil || replay {
		t.Fatalf("begin remote stop replay=%v job=%#v err=%v", replay, job, err)
	}
	if job.State != "active" || job.PriorWorkloadEpoch != 5 || job.WorkloadEpoch != 6 || job.ResultPlacement.Epoch != 6 ||
		job.ResultPlacement.Phase != minecraftremote.PhaseStoppingTarget || job.ResultPlacement.JobKind != minecraftremote.JobRemoteStop {
		t.Fatalf("remote stop did not persist both fenced workload epochs: %#v", job)
	}
}

func TestGenericPlacementTransitionRejectsTargetStageWithoutReceipt(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	now := time.Now().UTC().Truncate(time.Second)
	createInitialPlacementForTest(t, db, now, false)
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	current, _ := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	begin, _, err := db.AdvanceMinecraftPlacement(ctx, placementTransitionRequest(current, minecraftremote.ActionBeginOffload,
		"atomic-begin-offload-key-00001", "atomic-begin-offload-req-001", "atomic-begin"), now)
	if err != nil {
		t.Fatal(err)
	}
	current = begin.ResultPlacement
	stopSource := placementTransitionRequest(current, minecraftremote.ActionSourceStopped, "atomic-source-stop-key-0001", "atomic-source-stop-req-001", "atomic-source-stop")
	stopSource.Evidence.SourceStopped = true
	stopSource.Evidence.LocalStopped = true
	stopped, _, err := db.AdvanceMinecraftPlacement(ctx, stopSource, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	verified := placementTransitionRequest(stopped.ResultPlacement, minecraftremote.ActionBackupVerified,
		"atomic-backup-verified-key-01", "atomic-backup-verified-req-01", "atomic-backup")
	verified.Evidence.BackupVerified = true
	verified.Evidence.BackupID = strings.Repeat("b", 32)
	verified.Evidence.BackupSHA256 = strings.Repeat("c", 64)
	verified.Evidence.BackupBytes = 4096
	backup, _, err := db.AdvanceMinecraftPlacement(ctx, verified, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	stage := placementTransitionRequest(backup.ResultPlacement, minecraftremote.ActionTargetStaged,
		"atomic-target-staged-key-001", "atomic-target-staged-req-001", "atomic-stage")
	stage.Evidence.CandidateStaged = true
	stage.Evidence.RemoteStopped = true
	stage.Evidence.BackupID = verified.Evidence.BackupID
	stage.Evidence.BackupSHA256 = verified.Evidence.BackupSHA256
	stage.Evidence.BackupBytes = verified.Evidence.BackupBytes
	stage.NodeProof = &MinecraftPlacementNodeProof{RunnerID: "runner-east", RequestID: strings.Repeat("d", 32), SignedAt: now.Add(3 * time.Second)}
	if _, _, err := db.AdvanceMinecraftPlacement(ctx, stage, now.Add(3*time.Second)); !errors.Is(err, ErrMinecraftTargetStageReceiptRequired) {
		t.Fatalf("generic placement transition accepted target-stage booleans without a signed receipt: %v", err)
	}
	stored, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Revision != backup.ResultPlacement.Revision || stored.Phase != minecraftremote.PhaseStagingTarget {
		t.Fatalf("rejected generic target-stage request changed placement: %#v", stored)
	}
}

func TestMinecraftPlacementAbortRequiresRemoteStoppedNodeProof(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	enrollPlacementOwnerDevice(t, db, "owner-one", "owner-device")
	now := time.Now().UTC().Truncate(time.Second)
	createTestMinecraftRunner(t, db, "owner-one", "runner-east", now)
	if _, err := createInitialPlacementForTest(t, db, now, false); err != nil {
		t.Fatal(err)
	}
	current, err := db.GetMinecraftPlacement(ctx, "owner-one", "survival-world")
	if err != nil {
		t.Fatal(err)
	}
	begin, _, err := db.AdvanceMinecraftPlacement(ctx, placementTransitionRequest(current, minecraftremote.ActionBeginOffload,
		"abort-proof-begin-key-00000001", "abort-proof-begin-req-000001", "abort-proof-begin"), now)
	if err != nil {
		t.Fatal(err)
	}
	current = begin.ResultPlacement
	sourceStopped := placementTransitionRequest(current, minecraftremote.ActionSourceStopped,
		"abort-proof-source-key-000001", "abort-proof-source-req-000001", "abort-proof-source")
	sourceStopped.Evidence.SourceStopped = true
	sourceStopped.Evidence.LocalStopped = true
	stopped, _, err := db.AdvanceMinecraftPlacement(ctx, sourceStopped, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	backupVerified := placementTransitionRequest(stopped.ResultPlacement, minecraftremote.ActionBackupVerified,
		"abort-proof-backup-key-000001", "abort-proof-backup-req-000001", "abort-proof-backup")
	backupVerified.Evidence.BackupVerified = true
	backupVerified.Evidence.BackupID = strings.Repeat("b", 32)
	backupVerified.Evidence.BackupSHA256 = strings.Repeat("c", 64)
	backupVerified.Evidence.BackupBytes = 4096
	backup, _, err := db.AdvanceMinecraftPlacement(ctx, backupVerified, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	stagedPlacement, err := minecraftremote.AdvancePlacement(backup.ResultPlacement, minecraftremote.ActionTargetStaged, minecraftremote.PlacementEvidence{
		OwnerID: backup.ResultPlacement.OwnerID, ProfileID: backup.ResultPlacement.ProfileID, TargetID: backup.ResultPlacement.TargetID,
		JobID: backup.ResultPlacement.JobID, Epoch: backup.ResultPlacement.Epoch, CandidateStaged: true, RemoteStopped: true,
		BackupID: backupVerified.Evidence.BackupID, BackupSHA256: backupVerified.Evidence.BackupSHA256, BackupBytes: backupVerified.Evidence.BackupBytes,
	})
	if err != nil {
		t.Fatalf("target-stage state fixture is invalid: %v", err)
	}
	stagedJSON, err := json.Marshal(stagedPlacement)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?,updated_at=?
		WHERE owner_subject='owner-one' AND profile_id='survival-world'`, string(stagedJSON), stagedPlacement.Revision, stagedPlacement.Epoch,
		stagedPlacement.Phase, stagedPlacement.ActiveLocation, stagedPlacement.TargetID, stagedPlacement.JobID, stagedPlacement.JobKind,
		timestamp(now.Add(3*time.Second))); err != nil {
		t.Fatalf("persist target-stage test fixture: %v", err)
	}
	current = stagedPlacement
	abort := placementTransitionRequest(current, minecraftremote.ActionAbortBeforeStart,
		"abort-proof-abort-key-000001", "abort-proof-abort-req-000001", "abort-proof-abort")
	abort.Evidence.LocalStopped = true
	if _, _, err := db.AdvanceMinecraftPlacement(ctx, abort, now.Add(4*time.Second)); !errors.Is(err, minecraftremote.ErrMissingEvidence) {
		t.Fatalf("abort released the local placement without remote-stopped evidence: %v", err)
	}
	abort.Evidence.RemoteStopped = true
	if _, _, err := db.AdvanceMinecraftPlacement(ctx, abort, now.Add(4*time.Second)); !errors.Is(err, ErrMinecraftPlacementUnavailable) {
		t.Fatalf("abort accepted remote-stopped evidence without node proof: %v", err)
	}
	abort.NodeProof = &MinecraftPlacementNodeProof{RunnerID: "runner-east", RequestID: strings.Repeat("e", 32), SignedAt: now.Add(4 * time.Second)}
	aborted, replay, err := db.AdvanceMinecraftPlacement(ctx, abort, now.Add(4*time.Second))
	if err != nil || replay || aborted.State != "aborted" || aborted.ResultPlacement.Phase != minecraftremote.PhaseIdle ||
		aborted.ResultPlacement.ActiveLocation != minecraftremote.LocationLocal || aborted.ResultPlacement.RuntimeState != minecraftremote.RuntimeStopped {
		t.Fatalf("safe abort replay=%v job=%#v err=%v", replay, aborted, err)
	}
	var nonceCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id='runner-east' AND request_id=?`, strings.Repeat("e", 32)).Scan(&nonceCount); err != nil || nonceCount != 1 {
		t.Fatalf("abort proof nonce count=%d err=%v", nonceCount, err)
	}
}

func createInitialPlacementForTest(t *testing.T, db *Store, now time.Time, running bool) (MinecraftPlacementJob, error) {
	t.Helper()
	ownerID, err := db.GetOrCreateMinecraftOwnerID(context.Background(), "owner-one", now)
	if err != nil {
		return MinecraftPlacementJob{}, err
	}
	job, _, err := db.CreateInitialMinecraftPlacement(context.Background(), MinecraftPlacementCreateRequest{
		OwnerSubject: "owner-one", OwnerID: ownerID, DeviceID: "owner-device", ProfileID: "survival-world",
		RequestID: "initial-placement-request-0001", RequestKey: "initial-placement-idempotency-0001",
		RequestDigest: placementRequestDigest("initial-placement"), Running: running,
	}, now)
	return job, err
}

func placementTransitionRequest(current minecraftremote.Placement, action minecraftremote.PlacementAction, key, requestID, digestLabel string) MinecraftPlacementTransitionRequest {
	request := MinecraftPlacementTransitionRequest{
		OwnerSubject: "owner-one", DeviceID: "owner-device", ProfileID: current.ProfileID, RequestID: requestID,
		RequestKey: key, RequestDigest: placementRequestDigest(digestLabel), ExpectedRevision: current.Revision,
		ExpectedEpoch: current.Epoch, ExpectedJobID: current.JobID, ExpectedJobKind: current.JobKind, Action: action,
		Evidence: minecraftremote.PlacementEvidence{OwnerID: current.OwnerID, ProfileID: current.ProfileID,
			TargetID: current.TargetID, JobID: current.JobID, Epoch: current.Epoch},
	}
	switch action {
	case minecraftremote.ActionBeginOffload:
		request.Evidence.TargetID = "runner-east"
		request.Evidence.JobID = strings.Repeat("1", 32)
		request.Evidence.OwnerConfirmed = true
	}
	return request
}

func placementRequestDigest(label string) string {
	digest := sha256.Sum256([]byte(label))
	return hex.EncodeToString(digest[:])
}

func enrollPlacementOwnerDevice(t *testing.T, db *Store, ownerSubject, deviceID string) {
	t.Helper()
	publicKey := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if err := db.EnrollDevice(context.Background(), Device{ID: deviceID, UserSubject: ownerSubject,
		PublicKey: publicKey, Label: "Placement test owner device"}); err != nil {
		t.Fatal(err)
	}
}
