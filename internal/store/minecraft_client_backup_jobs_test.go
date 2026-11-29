package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMinecraftClientBackupLeaseExpiryReclaimsSameJob(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	profile := newMinecraftClientInstallInput(now)
	rawInput, err := json.Marshal(backupInputFromInstall(profile))
	if err != nil {
		t.Fatal(err)
	}
	request := MinecraftClientJob{ID: strings.Repeat("9", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: "backup-expiry-reclaim-request-01", Type: MinecraftClientBackupProfile, Input: rawInput}
	created, err := db.CreateMinecraftClientJob(ctx, request,
		minecraftClientJobAudit(owner, request.ID, "minecraft-backup-expiry-create-001", "minecraft.client.job.create"))
	if err != nil || created.State != "queued" {
		t.Fatalf("create backup = %#v, %v", created, err)
	}

	firstLease := strings.Repeat("a", 64)
	first, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-backup-expiry-claim-001", firstLease, now)
	if err != nil || !ok || first.ID != created.ID || first.Attempt != 1 || first.Type != MinecraftClientBackupProfile {
		t.Fatalf("first claim = %#v, %v, %v", first, ok, err)
	}

	secondLease := strings.Repeat("b", 64)
	reclaimAt := now.Add(MinecraftClientJobLeaseDuration + time.Second)
	second, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-backup-expiry-claim-002", secondLease, reclaimAt)
	if err != nil || !ok || second.ID != created.ID || second.Attempt != 2 || second.Type != MinecraftClientBackupProfile {
		t.Fatalf("reclaimed backup = %#v, %v, %v", second, ok, err)
	}
	if string(second.Input) != string(rawInput) {
		t.Fatalf("backup retry changed its pinned input: got %s, want %s", second.Input, rawInput)
	}

	result, err := json.Marshal(minecraftClientJobResult{Status: "backed-up", InstanceID: profile.InstanceID,
		BackupID: "20261118T120000Z-0123456789abcdef", FileCount: 2, TotalBytes: 24, CompletedAt: reclaimAt.Add(time.Second).Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	event := minecraftClientJobAudit(owner, created.ID, "minecraft-backup-expiry-complete-001", "minecraft.client.job.complete")
	event.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, event.RequestID, secondLease, result, reclaimAt.Add(time.Second), event); err != nil {
		t.Fatalf("complete reclaimed backup = %v", err)
	}
	stored, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || stored.State != "succeeded" || stored.Attempt != 2 {
		t.Fatalf("completed reclaimed backup = %#v, %v", stored, err)
	}
	var completed minecraftClientJobResult
	if err := json.Unmarshal(stored.Result, &completed); err != nil || completed.BackupID != "20261118T120000Z-0123456789abcdef" {
		t.Fatalf("stored backup result = %#v, %v", completed, err)
	}
}

func TestMinecraftClientBackupRestoreBindingAndRestoreExpiry(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	backupInput := newMinecraftClientInstallInput(now)
	backupRaw, _ := json.Marshal(backupInputFromInstall(backupInput))
	backup := MinecraftClientJob{ID: strings.Repeat("a", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: "backup-job-request-key-01", Type: MinecraftClientBackupProfile, Input: backupRaw}
	created, err := db.CreateMinecraftClientJob(ctx, backup, minecraftClientJobAudit(owner, backup.ID, "minecraft-backup-create-request-001", "minecraft.client.job.create"))
	if err != nil || created.State != "queued" {
		t.Fatalf("create backup = %#v, %v", created, err)
	}
	lease := strings.Repeat("b", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-backup-claim-request-001", lease, now); err != nil || !ok {
		t.Fatalf("claim backup = %v, %v", ok, err)
	}
	backupResult, _ := json.Marshal(minecraftClientJobResult{Status: "backed-up", InstanceID: backupInput.InstanceID,
		BackupID: "20261118T120000Z-0123456789abcdef", FileCount: 3, TotalBytes: 17, CompletedAt: now.Add(time.Second).Format(time.RFC3339Nano)})
	completeEvent := minecraftClientJobAudit(owner, created.ID, "minecraft-backup-complete-request-001", "minecraft.client.job.complete")
	completeEvent.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, completeEvent.RequestID, lease, backupResult, now.Add(time.Second), completeEvent); err != nil {
		t.Fatalf("complete backup = %v", err)
	}

	restoreRequest := minecraftClientRestoreRequestInput{SourceBackupJobID: created.ID, InstanceID: backupInput.InstanceID,
		ExpectedUpdatedAt: backupInput.ExpectedUpdatedAt, Instance: backupInput.Instance}
	restoreRaw, _ := json.Marshal(restoreRequest)
	restore := MinecraftClientJob{ID: strings.Repeat("c", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: "restore-job-request-key-01", Type: MinecraftClientRestoreProfile, Input: restoreRaw}
	queued, err := db.CreateMinecraftClientRestoreJob(ctx, restore, created.ID,
		minecraftClientJobAudit(owner, restore.ID, "minecraft-restore-create-request-001", "minecraft.client.job.create"))
	if err != nil || queued.State != "queued" {
		t.Fatalf("create restore = %#v, %v", queued, err)
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM minecraft_client_jobs WHERE job_id=?`, created.ID); err != nil {
		t.Fatalf("simulate expired source retention: %v", err)
	}
	replay := restore
	replay.ID = strings.Repeat("f", 32)
	replayed, err := db.CreateMinecraftClientRestoreJob(ctx, replay, created.ID,
		minecraftClientJobAudit(owner, replay.ID, "minecraft-restore-after-source-expiry", "minecraft.client.job.create"))
	if err != nil || replayed.ID != queued.ID {
		t.Fatalf("restore replay after source expiry = %#v, %v", replayed, err)
	}
	var workerInput minecraftClientRestoreInput
	if err := json.Unmarshal(queued.Input, &workerInput); err != nil || workerInput.SourceBackupJobID != created.ID || workerInput.BackupID != "20261118T120000Z-0123456789abcdef" {
		t.Fatalf("pinned restore input = %#v, %v", workerInput, err)
	}
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-restore-claim-request-001", strings.Repeat("d", 64), now.Add(2*time.Second)); err != nil || !ok {
		t.Fatalf("initial restore claim = %v, %v", ok, err)
	}
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-restore-claim-expired-001", strings.Repeat("e", 64), now.Add(3*time.Minute)); err != nil || ok {
		t.Fatalf("expired restore claim = %v, %v", ok, err)
	}
	stored, err := db.GetMinecraftClientJob(ctx, owner, queued.ID)
	if err != nil || stored.State != "needs-reconciliation" || stored.Attempt != 1 || stored.ErrorCode != "outcome_uncertain" {
		t.Fatalf("expired restore = %#v, %v", stored, err)
	}
	var another MinecraftClientJob
	if err := db.db.QueryRowContext(ctx, `SELECT state FROM minecraft_client_jobs WHERE job_id=?`, queued.ID).Scan(&another.State); err != nil || another.State == "queued" {
		t.Fatalf("uncertain restore was requeued: %#v, %v", another, err)
	}
}

func TestMinecraftClientRestoreRejectsUnboundSources(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	profileInput := newMinecraftClientInstallInput(now)
	backupRaw, _ := json.Marshal(backupInputFromInstall(profileInput))
	backup := MinecraftClientJob{ID: strings.Repeat("a", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: "backup-source-bind-key-01", Type: MinecraftClientBackupProfile, Input: backupRaw}
	backup, err := db.CreateMinecraftClientJob(ctx, backup, minecraftClientJobAudit(owner, backup.ID, "minecraft-source-backup-create", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}

	request := minecraftClientRestoreRequestInput{SourceBackupJobID: backup.ID, InstanceID: profileInput.InstanceID,
		ExpectedUpdatedAt: profileInput.ExpectedUpdatedAt, Instance: profileInput.Instance}
	newRestore := func(id, subject, workerID, key, source string, in minecraftClientRestoreRequestInput) MinecraftClientJob {
		in.SourceBackupJobID = source
		raw, _ := json.Marshal(in)
		return MinecraftClientJob{ID: id, OwnerSubject: subject, WorkerID: workerID, RequestKey: key, Type: MinecraftClientRestoreProfile, Input: raw}
	}
	wrongInstance := request
	wrongInstance.InstanceID = strings.Repeat("2", 32)
	wrongInstance.Instance.ID = wrongInstance.InstanceID
	for _, tc := range []struct {
		name, owner, worker, source string
		input                       minecraftClientRestoreRequestInput
	}{
		{"foreign owner", "another-owner", worker.ID, backup.ID, request},
		{"wrong worker", owner, "unpaired-worker", backup.ID, request},
		{"different instance", owner, worker.ID, backup.ID, wrongInstance},
		{"non-succeeded source", owner, worker.ID, strings.Repeat("e", 32), request},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job := newRestore(strings.Repeat("f", 32), tc.owner, tc.worker, "restore-source-key-"+strings.ReplaceAll(tc.name, " ", "-"), tc.source, tc.input)
			_, err := db.CreateMinecraftClientRestoreJob(ctx, job, tc.source,
				minecraftClientJobAudit(tc.owner, job.ID, "minecraft-restore-source-"+strings.ReplaceAll(tc.name, " ", "-"), "minecraft.client.job.create"))
			if !errors.Is(err, ErrWorkerJobUnavailable) {
				t.Fatalf("unbound source error = %v", err)
			}
		})
	}
}

func TestMinecraftClientBackupResultLimitsAndStrictSnapshot(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	in := newMinecraftClientInstallInput(now)
	backup := backupInputFromInstall(in)
	valid, _ := json.Marshal(map[string]any{"status": "backed-up", "instanceId": in.InstanceID,
		"backupId": "20261118T120000Z-0123456789abcdef", "fileCount": 1, "totalBytes": 0, "completedAt": now.Format(time.RFC3339Nano)})
	if _, _, err := validateMinecraftClientBackupResult(valid, backup); err != nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	oversized, _ := json.Marshal(minecraftClientJobResult{Status: "backed-up", InstanceID: in.InstanceID,
		BackupID: "20261118T120000Z-0123456789abcdef", FileCount: 1, TotalBytes: MaxMinecraftClientProgressBytes + 1, CompletedAt: now.Format(time.RFC3339Nano)})
	if _, _, err := validateMinecraftClientBackupResult(oversized, backup); err == nil {
		t.Fatal("oversized result was accepted")
	}
	badInput := backup
	badInput.Instance.Name = ""
	badRaw, _ := json.Marshal(badInput)
	if _, _, err := validateMinecraftClientBackupInput(badRaw); err == nil {
		t.Fatal("invalid profile snapshot was accepted")
	}
	failure, _ := json.Marshal(minecraftClientJobResult{Status: "failed", InstanceID: in.InstanceID, ErrorCode: "outcome_uncertain"})
	if _, _, err := validateMinecraftClientBackupResult(failure, backup); err == nil {
		t.Fatal("failed result accepted outcome_uncertain")
	}
}

func TestMinecraftClientJobsMigrateV24PreservingStates(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	ids := []string{strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 32), strings.Repeat("4", 32)}
	input := newMinecraftClientJobInput(now)
	rawInput, _ := json.Marshal(input)
	started, _ := json.Marshal(minecraftClientJobResult{Status: "started", InstanceID: input.InstanceID, SessionMode: "online", StartedAt: now.Format(time.RFC3339Nano)})
	failed, _ := json.Marshal(minecraftClientJobResult{Status: "failed", InstanceID: input.InstanceID, SessionMode: "online", ErrorCode: "launch_failed"})
	for i, id := range ids {
		if _, err := db.db.ExecContext(ctx, `INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,created_at,updated_at)
			VALUES(?,?,?,?,? ,?,'queued',0,?,?)`, id, owner, worker.ID, fmt.Sprintf("migration-v24-key-%d", i), MinecraftClientLaunchExisting, string(rawInput), timestamp(now), timestamp(now)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='leased',attempt=1,lease_token_hash=?,lease_expires_at=?,lease_started_at=?,progress_json=?,progress_updated_at=?,updated_at=?,cancel_requested=1 WHERE job_id=?`,
		strings.Repeat("a", 64), timestamp(now.Add(time.Minute)), timestamp(now), `{"phase":"leased","percent":41}`, timestamp(now.Add(10*time.Second)), timestamp(now.Add(11*time.Second)), ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='succeeded',attempt=2,result_json=?,progress_json=?,progress_updated_at=?,created_at=?,updated_at=? WHERE job_id=?`,
		string(started), `{"phase":"complete","percent":100}`, timestamp(now.Add(20*time.Second)), timestamp(now.Add(-2*time.Minute)), timestamp(now.Add(21*time.Second)), ids[2]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='failed',attempt=3,result_json=?,error_code='launch_failed',progress_json=?,progress_updated_at=?,created_at=?,updated_at=?,cancel_requested=1 WHERE job_id=?`,
		string(failed), `{"phase":"failed","percent":73}`, timestamp(now.Add(30*time.Second)), timestamp(now.Add(-3*time.Minute)), timestamp(now.Add(31*time.Second)), ids[3]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_client_jobs SET progress_json=?,progress_updated_at=?,created_at=?,updated_at=? WHERE job_id=?`,
		`{"phase":"queued","percent":0}`, timestamp(now.Add(5*time.Second)), timestamp(now.Add(-time.Minute)), timestamp(now.Add(6*time.Second)), ids[0]); err != nil {
		t.Fatal(err)
	}
	beforeMigration := readMinecraftClientMigrationRows(t, db.db, ids)
	var databasePath string
	if err := db.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(new(int), new(string), &databasePath); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM schema_migrations; INSERT INTO schema_migrations(version,applied_at) VALUES(24,?)`, timestamp(now)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	afterMigration := readMinecraftClientMigrationRows(t, migrated.db, ids)
	if len(afterMigration) != len(beforeMigration) {
		t.Fatalf("migration row count=%d want=%d", len(afterMigration), len(beforeMigration))
	}
	for id, want := range beforeMigration {
		if got := afterMigration[id]; got != want {
			t.Errorf("migration changed persisted job %s:\n got %#v\nwant %#v", id, got, want)
		}
	}
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version=%d err=%v", version, err)
	}
	var types string
	if err := migrated.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='minecraft_client_jobs'`).Scan(&types); err != nil ||
		!strings.Contains(types, MinecraftClientBackupProfile) || !strings.Contains(types, MinecraftClientRestoreProfile) {
		t.Fatalf("job type check missing new types: %s (%v)", types, err)
	}
	for name, want := range map[string]string{
		"minecraft_client_jobs_claim_idx": "CREATE INDEX minecraft_client_jobs_claim_idx ON minecraft_client_jobs(worker_id,state,created_at,job_id)",
		"minecraft_client_jobs_owner_idx": "CREATE INDEX minecraft_client_jobs_owner_idx ON minecraft_client_jobs(owner_subject,created_at DESC,job_id)",
	} {
		var got string
		if err := migrated.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&got); err != nil || got != want {
			t.Errorf("migrated index %s = %q, want %q (err %v)", name, got, want, err)
		}
	}
}

type minecraftClientMigrationRow struct {
	JobID, Owner, WorkerID, RequestKey, JobType, InputJSON, State string
	Attempt                                                       int
	LeaseTokenHash, LeaseExpiresAt, LeaseStartedAt                string
	ResultJSON, ErrorCode, ProgressJSON, ProgressUpdatedAt        string
	CreatedAt, UpdatedAt                                          string
	CancelRequested                                               int
}

func readMinecraftClientMigrationRows(t *testing.T, database *sql.DB, ids []string) map[string]minecraftClientMigrationRow {
	t.Helper()
	rows := make(map[string]minecraftClientMigrationRow, len(ids))
	for _, id := range ids {
		var row minecraftClientMigrationRow
		err := database.QueryRow(`SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
			lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,progress_json,progress_updated_at,
			created_at,updated_at,cancel_requested FROM minecraft_client_jobs WHERE job_id=?`, id).Scan(
			&row.JobID, &row.Owner, &row.WorkerID, &row.RequestKey, &row.JobType, &row.InputJSON, &row.State, &row.Attempt,
			&row.LeaseTokenHash, &row.LeaseExpiresAt, &row.LeaseStartedAt, &row.ResultJSON, &row.ErrorCode, &row.ProgressJSON,
			&row.ProgressUpdatedAt, &row.CreatedAt, &row.UpdatedAt, &row.CancelRequested)
		if err != nil {
			t.Fatalf("read migration fixture job %s: %v", id, err)
		}
		rows[id] = row
	}
	return rows
}

func backupInputFromInstall(input minecraftClientInstallInput) minecraftClientBackupInput {
	return minecraftClientBackupInput{InstanceID: input.InstanceID, ExpectedUpdatedAt: input.ExpectedUpdatedAt, Instance: input.Instance}
}
