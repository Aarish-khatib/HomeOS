package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"homeos/internal/workerjob"
)

func TestWorkerJobClaimCompleteAndReplayAreAtomic(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := createTestWorkerJob(t, ctx, db, owner, worker.ID, "Hello, 世界\nHomeOS")
	leaseHash := strings.Repeat("a", 64)
	claimed, ok, err := db.ClaimWorkerJob(ctx, worker.ID, "claim-request-0000000001", leaseHash, now)
	if err != nil || !ok || claimed.ID != job.ID || claimed.InputText != job.InputText || claimed.Attempt != 1 || claimed.State != "leased" {
		t.Fatalf("claim = %#v, %v, %v", claimed, ok, err)
	}
	if duplicate, claimedAgain, err := db.ClaimWorkerJob(ctx, worker.ID, "claim-request-0000000002", strings.Repeat("b", 64), now.Add(time.Second)); err != nil || claimedAgain || duplicate.ID != "" {
		t.Fatalf("second live claim = %#v, %v, %v", duplicate, claimedAgain, err)
	}
	result := countWorkerText(job.InputText)
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "complete-request-00000001", leaseHash, result, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "complete-request-00000002", leaseHash, result, now.Add(3*time.Second)); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("duplicate completion error = %v", err)
	}
	stored, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(4*time.Second))
	if err != nil || stored.State != "succeeded" || stored.Result == nil || !workerjob.EqualResults(*stored.Result, result) || stored.InputText != "" || stored.LeaseTokenHash != "" {
		t.Fatalf("stored job = %#v, %v", stored, err)
	}
	events, err := db.ListAudit(ctx, 10)
	if err != nil || len(events) != 4 || !hasWorkerJobAudit(events, "worker.job.complete") || !hasWorkerJobAudit(events, "worker.job.create") {
		t.Fatalf("job audit = %#v, %v", events, err)
	}
}

func TestWorkerJobRejectsWrongResultsAndRetriesExpiredLeases(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := createTestWorkerJob(t, ctx, db, owner, worker.ID, "one two")
	for attempt := 1; attempt <= MaxWorkerJobAttempts; attempt++ {
		tokenHash := strings.Repeat(string(rune('a'+attempt)), 64)
		claimed, ok, err := db.ClaimWorkerJob(ctx, worker.ID, "claim-retry-request-0000000"+string(rune('0'+attempt)), tokenHash, now.Add(time.Duration(attempt-1)*3*time.Minute))
		if err != nil || !ok || claimed.Attempt != attempt {
			t.Fatalf("claim attempt %d = %#v, %v, %v", attempt, claimed, ok, err)
		}
	}
	stored, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(12*time.Minute))
	if err != nil || stored.State != "failed" || stored.Attempt != MaxWorkerJobAttempts {
		t.Fatalf("exhausted job = %#v, %v", stored, err)
	}
	notifications, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "worker-job-failed" || notifications[0].SourceID != job.ID {
		t.Fatalf("exhausted worker job notification = %#v, %v", notifications, err)
	}
}

func TestCSVSummaryWorkerJobClaimAndCoordinatorRecompute(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: worker.ID,
		Type: WorkerJobCSVSummaryType, InputText: "city,population\nA,10\nB,\nC,  \n", State: "queued"}
	created, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "csv-job-create-request-000001"))
	if err != nil || created.State != "queued" {
		t.Fatalf("create CSV job=%#v err=%v", created, err)
	}
	leaseHash := strings.Repeat("a", 64)
	claimed, ok, err := db.ClaimWorkerJob(ctx, worker.ID, "csv-job-claim-request-000001", leaseHash, now)
	if err != nil || !ok || claimed.Type != WorkerJobCSVSummaryType || claimed.InputText != job.InputText {
		t.Fatalf("claim CSV job=%#v ok=%v err=%v", claimed, ok, err)
	}
	wrong := WorkerJobResult{Words: 1, Runes: 1, Bytes: 1}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "csv-job-wrong-result-000001", leaseHash, wrong, now.Add(time.Second)); !errors.Is(err, ErrWorkerJobConflict) {
		t.Fatalf("wrong result error=%v", err)
	}
	correct, err := workerjob.Compute(WorkerJobCSVSummaryType, job.InputText)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "csv-job-complete-request-00001", leaseHash, correct, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(3*time.Second))
	if err != nil || stored.State != "succeeded" || stored.Result == nil || !workerjob.EqualResults(*stored.Result, correct) {
		t.Fatalf("stored CSV result=%#v err=%v", stored, err)
	}
}

func TestJSONSummaryWorkerJobClaimAndCoordinatorRecompute(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: worker.ID,
		Type: WorkerJobJSONSummaryType, InputText: `{"private":"secret","values":[1,true,null]}`, State: "queued"}
	created, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "json-job-create-request-0001"))
	if err != nil || created.State != "queued" {
		t.Fatalf("create JSON job=%#v err=%v", created, err)
	}
	leaseHash := strings.Repeat("a", 64)
	claimed, ok, err := db.ClaimWorkerJob(ctx, worker.ID, "json-job-claim-request-00001", leaseHash, now)
	if err != nil || !ok || claimed.Type != WorkerJobJSONSummaryType || claimed.InputText != job.InputText {
		t.Fatalf("claim JSON job=%#v ok=%v err=%v", claimed, ok, err)
	}
	wrong := WorkerJobResult{Words: 1, Runes: 1, Bytes: 1}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "json-job-wrong-result-000001", leaseHash, wrong, now.Add(time.Second)); !errors.Is(err, ErrWorkerJobConflict) {
		t.Fatalf("wrong JSON result error=%v", err)
	}
	correct, err := workerjob.Compute(WorkerJobJSONSummaryType, job.InputText)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "json-job-complete-request-0001", leaseHash, correct, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(3*time.Second))
	if err != nil || stored.State != "succeeded" || stored.Result == nil || !workerjob.EqualResults(*stored.Result, correct) {
		t.Fatalf("stored JSON result=%#v err=%v", stored, err)
	}
}

func TestMarkdownHeadingSummaryWorkerJobClaimAndCoordinatorRecompute(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	input := "# visible\n```md\n## private heading\n```\n### visible too"
	job := WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: worker.ID,
		Type: WorkerJobMarkdownHeadingSummaryType, InputText: input, State: "queued"}
	created, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "md-job-create-request-0000001"))
	if err != nil || created.State != "queued" {
		t.Fatalf("create Markdown job=%#v err=%v", created, err)
	}
	leaseHash := strings.Repeat("a", 64)
	claimed, ok, err := db.ClaimWorkerJob(ctx, worker.ID, "md-job-claim-request-000001", leaseHash, now)
	if err != nil || !ok || claimed.Type != WorkerJobMarkdownHeadingSummaryType || claimed.InputText != input {
		t.Fatalf("claim Markdown job=%#v ok=%v err=%v", claimed, ok, err)
	}
	wrong, err := workerjob.Compute(WorkerJobMarkdownHeadingSummaryType, "# different")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "md-job-wrong-result-request-01", leaseHash, wrong, now.Add(time.Second)); !errors.Is(err, ErrWorkerJobConflict) {
		t.Fatalf("wrong Markdown result error=%v", err)
	}
	correct, err := workerjob.Compute(WorkerJobMarkdownHeadingSummaryType, input)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "md-job-complete-request-00001", leaseHash, correct, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(3*time.Second))
	if err != nil || stored.State != "succeeded" || stored.Result == nil || !workerjob.EqualResults(*stored.Result, correct) {
		t.Fatalf("stored Markdown result=%#v err=%v", stored, err)
	}
	encoded, err := json.Marshal(stored.Result)
	if err != nil || strings.Contains(string(encoded), "private heading") || !strings.Contains(string(encoded), `"markdownSummary"`) {
		t.Fatalf("stored result exposed source or lacks summary: %s err=%v", encoded, err)
	}
}

func TestLogSummaryWorkerJobClaimAndCoordinatorRecompute(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	input := "[INFO] ready\nprivate payload\n \t\n"
	job := WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: worker.ID,
		Type: WorkerJobLogSummaryType, InputText: input, State: "queued"}
	created, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "log-job-create-request-000001"))
	if err != nil || created.State != "queued" {
		t.Fatalf("create log-summary job=%#v err=%v", created, err)
	}
	leaseHash := strings.Repeat("a", 64)
	claimed, ok, err := db.ClaimWorkerJob(ctx, worker.ID, "log-job-claim-request-000001", leaseHash, now)
	if err != nil || !ok || claimed.Type != WorkerJobLogSummaryType || claimed.InputText != input {
		t.Fatalf("claim log-summary job=%#v ok=%v err=%v", claimed, ok, err)
	}
	wrong, err := workerjob.Compute(WorkerJobLogSummaryType, "different")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "log-job-wrong-result-000001", leaseHash, wrong, now.Add(time.Second)); !errors.Is(err, ErrWorkerJobConflict) {
		t.Fatalf("wrong log-summary result error=%v", err)
	}
	storedLease, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(time.Second))
	if err != nil || storedLease.State != "leased" || storedLease.LeaseTokenHash != "" {
		t.Fatalf("wrong result consumed the lease: job=%#v err=%v", storedLease, err)
	}
	correct, err := workerjob.Compute(WorkerJobLogSummaryType, input)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "log-job-complete-request-0001", leaseHash, correct, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(3*time.Second))
	if err != nil || stored.State != "succeeded" || stored.Result == nil || !workerjob.EqualResults(*stored.Result, correct) {
		t.Fatalf("stored log-summary result=%#v err=%v", stored, err)
	}
	encoded, err := json.Marshal(stored.Result)
	if err != nil || strings.Contains(string(encoded), "private payload") || !strings.Contains(string(encoded), `"logSummary"`) {
		t.Fatalf("stored result exposed source or lacks summary: %s err=%v", encoded, err)
	}
}

func TestWorkerJobCapabilityIsTypeSpecificAndClaimSkipsUnsupportedQueuedType(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	csvJob := WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: worker.ID,
		Type: WorkerJobCSVSummaryType, InputText: "a\n1\n", State: "queued"}
	if _, err := db.CreateWorkerJob(ctx, csvJob, jobAudit(owner, csvJob.ID, "csv-cap-create-request-00001")); err != nil {
		t.Fatal(err)
	}
	jsonJob := WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: worker.ID,
		Type: WorkerJobJSONSummaryType, InputText: `{"a":1}`, State: "queued"}
	if _, err := db.CreateWorkerJob(ctx, jsonJob, jobAudit(owner, jsonJob.ID, "json-cap-create-request-0001")); err != nil {
		t.Fatal(err)
	}
	logJob := WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: worker.ID,
		Type: WorkerJobLogSummaryType, InputText: "[INFO] queued", State: "queued"}
	if _, err := db.CreateWorkerJob(ctx, logJob, jobAudit(owner, logJob.ID, "log-cap-create-request-00001")); err != nil {
		t.Fatalf("worker with log-summary capability rejected job: %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_workers SET capabilities_json='["cpu.word-count"]' WHERE worker_id=?`, worker.ID); err != nil {
		t.Fatal(err)
	}
	incompatibleLogJob := WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: worker.ID,
		Type: WorkerJobLogSummaryType, InputText: "[INFO] unsupported", State: "queued"}
	if _, err := db.CreateWorkerJob(ctx, incompatibleLogJob, jobAudit(owner, incompatibleLogJob.ID, "log-cap-reject-request-00001")); !errors.Is(err, ErrWorkerJobIncompatible) {
		t.Fatalf("worker without log-summary capability create error=%v", err)
	}
	wordJob := newTestWorkerJob(owner, worker.ID, "supported job behind an incompatible one")
	if _, err := db.CreateWorkerJob(ctx, wordJob, jobAudit(owner, wordJob.ID, "word-cap-create-request-0001")); err != nil {
		t.Fatal(err)
	}
	claimed, ok, err := db.ClaimWorkerJob(ctx, worker.ID, "csv-cap-claim-request-000001", strings.Repeat("a", 64), time.Now())
	if err != nil || !ok || claimed.ID != wordJob.ID || claimed.Type != WorkerJobWordCountType {
		t.Fatalf("claim did not skip unsupported CSV job: job=%#v ok=%v err=%v", claimed, ok, err)
	}
	got, err := db.GetWorkerJob(ctx, owner, worker.ID, csvJob.ID, time.Now())
	if err != nil || got.State != "queued" {
		t.Fatalf("incompatible claim changed CSV job: %#v err=%v", got, err)
	}
	got, err = db.GetWorkerJob(ctx, owner, worker.ID, jsonJob.ID, time.Now())
	if err != nil || got.State != "queued" {
		t.Fatalf("incompatible claim changed JSON job: %#v err=%v", got, err)
	}
	got, err = db.GetWorkerJob(ctx, owner, worker.ID, logJob.ID, time.Now())
	if err != nil || got.State != "queued" {
		t.Fatalf("incompatible claim changed log-summary job: %#v err=%v", got, err)
	}
}

func TestWorkerJobsMigrateV25PreservingEveryColumnAndIndexes(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	ids := []string{"00000000000000000000000000000001", "00000000000000000000000000000002", "00000000000000000000000000000003", "00000000000000000000000000000004", "00000000000000000000000000000005"}
	var databasePath string
	if err := db.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(new(int), new(string), &databasePath); err != nil {
		t.Fatal(err)
	}
	legacyResult, err := workerjob.Compute(WorkerJobWordCountType, "succeeded legacy")
	if err != nil {
		t.Fatal(err)
	}
	legacyResultJSON, _ := json.Marshal(legacyResult)
	if _, err := db.db.ExecContext(ctx, `DROP INDEX worker_jobs_claim_idx; DROP INDEX worker_jobs_owner_idx;
		ALTER TABLE worker_jobs RENAME TO worker_jobs_v26;
		CREATE TABLE worker_jobs (
			job_id TEXT PRIMARY KEY, owner_subject TEXT NOT NULL REFERENCES household_users(subject),
			worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id), job_type TEXT NOT NULL CHECK(job_type='text.word-count'),
			input_text TEXT NOT NULL CHECK(length(CAST(input_text AS BLOB)) BETWEEN 0 AND 32768),
			state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
			attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
			lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
			lease_expires_at TEXT NOT NULL DEFAULT '', result_json TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
			CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
			CHECK((state='succeeded' AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 1024) OR (state<>'succeeded' AND result_json=''))
		);
		INSERT INTO worker_jobs VALUES
			(?,? ,?,'text.word-count','queued input','queued',0,'','','',?,?),
			(?,? ,?,'text.word-count','leased input','leased',1,?,?, '',?,?),
			(?,? ,?,'text.word-count','succeeded legacy','succeeded',2,'','',?,?,?),
			(?,? ,?,'text.word-count','failed input','failed',3,'','', '',?,?),
			(?,? ,?,'text.word-count','cancelled input','cancelled',1,'','', '',?,?);
		DROP TABLE worker_jobs_v26;
		CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,state,created_at,job_id);
		CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id);`,
		ids[0], owner, worker.ID, timestamp(now), timestamp(now),
		ids[1], owner, worker.ID, strings.Repeat("a", 64), timestamp(now.Add(time.Minute)), timestamp(now), timestamp(now),
		ids[2], owner, worker.ID, string(legacyResultJSON), timestamp(now.Add(-2*time.Minute)), timestamp(now.Add(time.Second)),
		ids[3], owner, worker.ID, timestamp(now.Add(-time.Minute)), timestamp(now.Add(2*time.Second)),
		ids[4], owner, worker.ID, timestamp(now.Add(-3*time.Minute)), timestamp(now.Add(3*time.Second))); err != nil {
		t.Fatalf("prepare schema-25 worker jobs: %v", err)
	}
	before := readWorkerJobMigrationRows(t, db.db)
	if _, err := db.db.ExecContext(ctx, `DELETE FROM schema_migrations; INSERT INTO schema_migrations(version,applied_at) VALUES(25,?)`, timestamp(now)); err != nil {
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
	after := readWorkerJobMigrationRows(t, migrated.db)
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("schema-26 migration changed worker rows:\n got %#v\nwant %#v", after, before)
	}
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version=%d err=%v", version, err)
	}
	for name, want := range map[string]string{
		"worker_jobs_claim_idx": "CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,routing_mode,state,created_at,job_id)",
		"worker_jobs_owner_idx": "CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id)",
	} {
		var got string
		if err := migrated.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&got); err != nil || got != want {
			t.Errorf("migrated index %s=%q want %q err=%v", name, got, want, err)
		}
	}
	if _, err := migrated.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,'queued',0,?,?)`, "00000000000000000000000000000006", owner, worker.ID, WorkerJobCSVSummaryType, "a\n1\n", timestamp(now), timestamp(now)); err != nil {
		t.Fatalf("schema-28 CSV job type was rejected: %v", err)
	}
	if _, err := migrated.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,'queued',0,?,?)`, "00000000000000000000000000000008", owner, worker.ID, WorkerJobJSONSummaryType, `{"a":1}`, timestamp(now), timestamp(now)); err != nil {
		t.Fatalf("schema-28 JSON job type was rejected: %v", err)
	}
	if _, err := migrated.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,'queued',0,?,?)`, "00000000000000000000000000000009", owner, worker.ID, WorkerJobLogSummaryType, "[INFO] ok", timestamp(now), timestamp(now)); err != nil {
		t.Fatalf("schema-28 log-summary job type was rejected: %v", err)
	}
	if _, err := migrated.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,'queued',0,?,?)`, "0000000000000000000000000000001a", owner, worker.ID, WorkerJobMarkdownHeadingSummaryType, "# ready", timestamp(now), timestamp(now)); err != nil {
		t.Fatalf("schema-34 Markdown summary job type was rejected: %v", err)
	}
	if _, err := migrated.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,'queued',0,?,?)`, "00000000000000000000000000000007", owner, worker.ID, "shell.exec", "", timestamp(now), timestamp(now)); err == nil {
		t.Fatal("schema-28 accepted an arbitrary job type")
	}
}

func TestWorkerJobsMigrateV27PreservesAllStatesTypesAndIndexes(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	var databasePath string
	if err := db.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(new(int), new(string), &databasePath); err != nil {
		t.Fatal(err)
	}
	wordResult, _ := workerjob.Compute(WorkerJobWordCountType, "legacy word")
	csvResult, _ := workerjob.Compute(WorkerJobCSVSummaryType, "name\nvalue\n")
	jsonResult, _ := workerjob.Compute(WorkerJobJSONSummaryType, `{"old":true}`)
	wordJSON, _ := json.Marshal(wordResult)
	csvJSON, _ := json.Marshal(csvResult)
	jsonJSON, _ := json.Marshal(jsonResult)
	fixtures := []struct {
		id, jobType, input, state, leaseHash, expires, result string
		attempt                                               int
	}{
		{"00000000000000000000000000000011", WorkerJobWordCountType, "queued", "queued", "", "", "", 0},
		{"00000000000000000000000000000012", WorkerJobCSVSummaryType, "a\nb\n", "leased", strings.Repeat("b", 64), timestamp(now.Add(time.Minute)), "", 1},
		{"00000000000000000000000000000013", WorkerJobJSONSummaryType, `{"old":true}`, "succeeded", "", "", string(jsonJSON), 1},
		{"00000000000000000000000000000014", WorkerJobWordCountType, "failed", "failed", "", "", "", 3},
		{"00000000000000000000000000000015", WorkerJobCSVSummaryType, "a\nb\n", "cancelled", "", "", "", 1},
		{"00000000000000000000000000000016", WorkerJobWordCountType, "legacy word", "succeeded", "", "", string(wordJSON), 1},
		{"00000000000000000000000000000017", WorkerJobCSVSummaryType, "name\nvalue\n", "succeeded", "", "", string(csvJSON), 1},
	}
	if _, err := db.db.ExecContext(ctx, `DROP INDEX worker_jobs_claim_idx; DROP INDEX worker_jobs_owner_idx;
		ALTER TABLE worker_jobs RENAME TO worker_jobs_v28;
		CREATE TABLE worker_jobs (
			job_id TEXT PRIMARY KEY, owner_subject TEXT NOT NULL REFERENCES household_users(subject),
			worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
			job_type TEXT NOT NULL CHECK(job_type IN ('text.word-count','text.csv-summary','text.json-summary')),
			input_text TEXT NOT NULL CHECK(length(CAST(input_text AS BLOB)) BETWEEN 0 AND 32768),
			state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
			attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
			lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
			lease_expires_at TEXT NOT NULL DEFAULT '', result_json TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
			CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
			CHECK((state='succeeded' AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 8192) OR (state<>'succeeded' AND result_json=''))
		);`); err != nil {
		t.Fatalf("prepare schema-27 worker jobs: %v", err)
	}
	for _, fixture := range fixtures {
		if _, err := db.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, fixture.id, owner, worker.ID, fixture.jobType, fixture.input, fixture.state, fixture.attempt,
			fixture.leaseHash, fixture.expires, fixture.result, timestamp(now), timestamp(now)); err != nil {
			t.Fatalf("insert schema-27 %s row: %v", fixture.state, err)
		}
	}
	if _, err := db.db.ExecContext(ctx, `CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,state,created_at,job_id);
		CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id);
		DELETE FROM schema_migrations; INSERT INTO schema_migrations(version,applied_at) VALUES(27,?)`, timestamp(now)); err != nil {
		t.Fatal(err)
	}
	before := readWorkerJobMigrationRows(t, db.db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	if after := readWorkerJobMigrationRows(t, migrated.db); !reflect.DeepEqual(after, before) {
		t.Fatalf("schema-28 migration changed worker rows:\n got %#v\nwant %#v", after, before)
	}
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version=%d err=%v", version, err)
	}
	var nonPinned int
	if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_jobs WHERE routing_mode<>'pinned'`).Scan(&nonPinned); err != nil || nonPinned != 0 {
		t.Fatalf("legacy worker jobs changed routing mode count=%d err=%v", nonPinned, err)
	}
	var candidateTableCount int
	if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='worker_job_candidates'`).Scan(&candidateTableCount); err != nil || candidateTableCount != 1 {
		t.Fatalf("candidate table count=%d err=%v", candidateTableCount, err)
	}
	foreignKeyRows, err := migrated.db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	if foreignKeyRows.Next() {
		var table, parent string
		var rowID sql.NullInt64
		var foreignKeyID int
		if err := foreignKeyRows.Scan(&table, &rowID, &parent, &foreignKeyID); err != nil {
			t.Fatal(err)
		}
		foreignKeyRows.Close()
		t.Fatalf("schema migration has a foreign-key violation: table=%s parent=%s row=%v fk=%d", table, parent, rowID, foreignKeyID)
	}
	if err := foreignKeyRows.Err(); err != nil {
		foreignKeyRows.Close()
		t.Fatal(err)
	}
	if err := foreignKeyRows.Close(); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"worker_jobs_claim_idx": "CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,routing_mode,state,created_at,job_id)",
		"worker_jobs_owner_idx": "CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id)",
	} {
		var got string
		if err := migrated.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&got); err != nil || got != want {
			t.Errorf("migrated index %s=%q want %q err=%v", name, got, want, err)
		}
	}
	if _, err := migrated.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,'queued',0,?,?)`, "00000000000000000000000000000018", owner, worker.ID, WorkerJobLogSummaryType, "[INFO] ready", timestamp(now), timestamp(now)); err != nil {
		t.Fatalf("schema-28 rejected log-summary: %v", err)
	}
	if _, err := migrated.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,'queued',0,?,?)`, "00000000000000000000000000000019", owner, worker.ID, "shell.exec", "", timestamp(now), timestamp(now)); err == nil {
		t.Fatal("schema-28 accepted arbitrary job type")
	}
}

func TestWorkerJobsMigrateV26PreservesCSVRowsAndIndexes(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	job := WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: worker.ID,
		Type: WorkerJobCSVSummaryType, InputText: "a,b\n1,2\n", State: "queued"}
	if _, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "json-migration-create-00001")); err != nil {
		t.Fatal(err)
	}
	completedInput := "city,count\nParis,2\n"
	completedResult, err := workerjob.Compute(WorkerJobCSVSummaryType, completedInput)
	if err != nil {
		t.Fatal(err)
	}
	completedJSON, err := json.Marshal(completedResult)
	if err != nil {
		t.Fatal(err)
	}
	insertFixture := `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`
	fixtures := []struct {
		id, jobType, input, state  string
		attempt                    int
		leaseHash, expires, result string
	}{
		{id: fmt.Sprintf("%032x", workerJobTestID.Add(1)), jobType: WorkerJobCSVSummaryType, input: "a\nb\n", state: "leased", attempt: 1,
			leaseHash: strings.Repeat("b", 64), expires: timestamp(now.Add(time.Minute))},
		{id: fmt.Sprintf("%032x", workerJobTestID.Add(1)), jobType: WorkerJobCSVSummaryType, input: completedInput, state: "succeeded", attempt: 1,
			result: string(completedJSON)},
		{id: fmt.Sprintf("%032x", workerJobTestID.Add(1)), jobType: WorkerJobWordCountType, input: "failed input", state: "failed", attempt: MaxWorkerJobAttempts},
		{id: fmt.Sprintf("%032x", workerJobTestID.Add(1)), jobType: WorkerJobCSVSummaryType, input: "a\nb\n", state: "cancelled", attempt: 1},
	}
	for _, fixture := range fixtures {
		if _, err := db.db.ExecContext(ctx, insertFixture, fixture.id, owner, worker.ID, fixture.jobType, fixture.input,
			fixture.state, fixture.attempt, fixture.leaseHash, fixture.expires, fixture.result, timestamp(now), timestamp(now)); err != nil {
			t.Fatalf("insert schema-26 %s fixture: %v", fixture.state, err)
		}
	}
	var databasePath string
	if err := db.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(new(int), new(string), &databasePath); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP INDEX worker_jobs_claim_idx; DROP INDEX worker_jobs_owner_idx;
		ALTER TABLE worker_jobs RENAME TO worker_jobs_v27;
		CREATE TABLE worker_jobs (
			job_id TEXT PRIMARY KEY, owner_subject TEXT NOT NULL REFERENCES household_users(subject),
			worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
			job_type TEXT NOT NULL CHECK(job_type IN ('text.word-count','text.csv-summary')),
			input_text TEXT NOT NULL CHECK(length(CAST(input_text AS BLOB)) BETWEEN 0 AND 32768),
			state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
			attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
			lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
			lease_expires_at TEXT NOT NULL DEFAULT '', result_json TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
			CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
			CHECK((state='succeeded' AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 8192) OR (state<>'succeeded' AND result_json=''))
		);
		INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at)
		SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at FROM worker_jobs_v27;
		DROP TABLE worker_jobs_v27;
		CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,state,created_at,job_id);
		CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id);
		DELETE FROM schema_migrations;
		INSERT INTO schema_migrations(version,applied_at) VALUES(26,?);`, timestamp(now)); err != nil {
		t.Fatalf("prepare schema-26 CSV history: %v", err)
	}
	before := readWorkerJobMigrationRows(t, db.db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	after := readWorkerJobMigrationRows(t, migrated.db)
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("schema-27 migration changed CSV rows: got %#v want %#v", after, before)
	}
	validated, err := migrated.GetWorkerJob(ctx, owner, worker.ID, fixtures[1].id, now.Add(time.Second))
	if err != nil || validated.State != "succeeded" || validated.Result == nil {
		t.Fatalf("migrated succeeded CSV result=%#v err=%v", validated, err)
	}
	for name, want := range map[string]string{
		"worker_jobs_claim_idx": "CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,routing_mode,state,created_at,job_id)",
		"worker_jobs_owner_idx": "CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id)",
	} {
		var got string
		if err := migrated.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&got); err != nil || got != want {
			t.Errorf("migrated index %s=%q want %q err=%v", name, got, want, err)
		}
	}
}

type workerJobMigrationRow struct {
	ID, Owner, Worker, Type, Input, State string
	Attempt                               int
	LeaseHash, LeaseExpires, Result       string
	Created, Updated                      string
}

func readWorkerJobMigrationRows(t *testing.T, database *sql.DB) []workerJobMigrationRow {
	t.Helper()
	rows, err := database.Query(`SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at FROM worker_jobs ORDER BY job_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var result []workerJobMigrationRow
	for rows.Next() {
		var row workerJobMigrationRow
		if err := rows.Scan(&row.ID, &row.Owner, &row.Worker, &row.Type, &row.Input, &row.State, &row.Attempt,
			&row.LeaseHash, &row.LeaseExpires, &row.Result, &row.Created, &row.Updated); err != nil {
			t.Fatal(err)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestReconcileExpiredWorkerJobsUsesExistingRetryRules(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := createTestWorkerJob(t, ctx, db, owner, worker.ID, "periodic sweep")
	leaseHash := strings.Repeat("a", 64)
	if _, claimed, err := db.ClaimWorkerJob(ctx, worker.ID, "sweep-claim-request-0000000001", leaseHash, now); err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	sweepTime := now.Add(3 * time.Minute)
	if err := db.ReconcileExpiredWorkerJobs(ctx, sweepTime); err != nil {
		t.Fatal(err)
	}
	requeued, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, sweepTime)
	if err != nil || requeued.State != "queued" || requeued.Attempt != 1 || requeued.LeaseTokenHash != "" {
		t.Fatalf("swept worker job = %#v, %v", requeued, err)
	}
	notifications, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(notifications) != 0 {
		t.Fatalf("non-final retry notifications = %#v, %v", notifications, err)
	}
	if _, claimed, err := db.ClaimWorkerJob(ctx, worker.ID, "sweep-claim-request-0000000002", strings.Repeat("b", 64), sweepTime); err != nil || !claimed {
		t.Fatalf("second claim = %v, %v", claimed, err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE worker_jobs SET attempt=?,lease_expires_at=? WHERE job_id=?`,
		MaxWorkerJobAttempts, timestamp(sweepTime.Add(-time.Second)), job.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.ReconcileExpiredWorkerJobs(ctx, sweepTime); err != nil {
		t.Fatal(err)
	}
	failed, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, sweepTime)
	if err != nil || failed.State != "failed" || failed.Attempt != MaxWorkerJobAttempts || failed.LeaseTokenHash != "" {
		t.Fatalf("exhausted swept job = %#v, %v", failed, err)
	}
	notifications, err = db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(notifications) != 1 || notifications[0].SourceID != job.ID {
		t.Fatalf("exhausted sweep notification = %#v, %v", notifications, err)
	}
	if err := db.ReconcileExpiredWorkerJobs(ctx, time.Time{}); err == nil {
		t.Fatal("zero-time worker sweep was accepted")
	}
}

func TestWorkerFailureNotificationInsertFailureRollsBackLeaseFinalization(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := createTestWorkerJob(t, ctx, db, owner, worker.ID, "injected failure")
	for attempt := 1; attempt <= MaxWorkerJobAttempts; attempt++ {
		claimAt := now.Add(time.Duration(attempt-1) * 3 * time.Minute)
		claim, ok, err := db.ClaimWorkerJob(ctx, worker.ID, fmt.Sprintf("inject-claim-request-%08d", attempt), strings.Repeat(string(rune('a'+attempt)), 64), claimAt)
		if err != nil || !ok || claim.Attempt != attempt {
			t.Fatalf("claim attempt %d = %#v, %v, %v", attempt, claim, ok, err)
		}
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER reject_notification BEFORE INSERT ON notifications BEGIN SELECT RAISE(ABORT,'injected notification failure'); END`); err != nil {
		t.Fatal(err)
	}
	finalExpiry := now.Add(time.Duration(MaxWorkerJobAttempts) * 3 * time.Minute)
	if _, claimed, err := db.ClaimWorkerJob(ctx, worker.ID, "inject-final-expiry-request-0001", strings.Repeat("c", 64), finalExpiry); err == nil || claimed {
		t.Fatalf("final expiry with rejected notification = claimed %v, err %v", claimed, err)
	}
	var state, leaseHash string
	if err := db.db.QueryRowContext(ctx, `SELECT state,lease_token_hash FROM worker_jobs WHERE job_id=?`, job.ID).Scan(&state, &leaseHash); err != nil || state != "leased" || leaseHash == "" {
		t.Fatalf("source job after failed notification = state %q lease %q, %v", state, leaseHash, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER reject_notification`); err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := db.ClaimWorkerJob(ctx, worker.ID, "inject-final-expiry-request-0002", strings.Repeat("d", 64), finalExpiry); err != nil || claimed {
		t.Fatalf("retry final expiry = claimed %v, err %v", claimed, err)
	}
	items, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(items) != 1 || items[0].SourceID != job.ID {
		t.Fatalf("retried failure notification = %#v, %v", items, err)
	}
}

func TestReconcileExpiredWorkerJobsHoldsMinecraftRestoreForReview(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	profileInput := newMinecraftClientJobInput(now)
	restoreInput := minecraftClientRestoreInput{SourceBackupJobID: strings.Repeat("b", 32), BackupID: "20261118T120000Z-0123456789abcdef",
		InstanceID: profileInput.InstanceID, ExpectedUpdatedAt: profileInput.ExpectedUpdatedAt, Instance: profileInput.Instance}
	inputJSON, err := json.Marshal(restoreInput)
	if err != nil {
		t.Fatal(err)
	}
	jobID := strings.Repeat("d", 32)
	leaseHash := strings.Repeat("e", 64)
	leaseExpiry := timestamp(now.Add(-time.Second))
	if _, err := db.db.ExecContext(ctx, `INSERT INTO minecraft_client_jobs
		(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,created_at,updated_at)
		VALUES(?,?,?,?,?,?,'leased',1,?,?,?, ?,?)`, jobID, owner, worker.ID, "sweep-restore-request", MinecraftClientRestoreProfile,
		string(inputJSON), leaseHash, leaseExpiry, timestamp(now.Add(-2*time.Minute)), timestamp(now.Add(-3*time.Minute)), timestamp(now.Add(-3*time.Minute))); err != nil {
		t.Fatal(err)
	}
	if err := db.ReconcileExpiredWorkerJobs(ctx, now); err != nil {
		t.Fatal(err)
	}
	var state, errorCode, leaseTokenHash string
	var resultJSON string
	if err := db.db.QueryRowContext(ctx, `SELECT state,error_code,lease_token_hash,result_json FROM minecraft_client_jobs WHERE job_id=?`, jobID).
		Scan(&state, &errorCode, &leaseTokenHash, &resultJSON); err != nil {
		t.Fatal(err)
	}
	var result minecraftClientJobResult
	if err := json.Unmarshal([]byte(resultJSON), &result); err != nil || state != "needs-reconciliation" || errorCode != "outcome_uncertain" ||
		leaseTokenHash != "" || result.Status != "needs-reconciliation" || result.ErrorCode != "outcome_uncertain" {
		t.Fatalf("expired restore was not held for review: state=%q code=%q lease=%q result=%#v err=%v", state, errorCode, leaseTokenHash, result, err)
	}
}

func TestWorkerJobClaimersCannotLeaseSameJobTwice(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	createTestWorkerJob(t, ctx, db, owner, worker.ID, "race")
	now := time.Now().UTC().Truncate(time.Second)
	var wg sync.WaitGroup
	var mu sync.Mutex
	claims := 0
	for index := 0; index < 2; index++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			requestID := "race-claim-request-000000000" + string(rune('1'+index))
			_, ok, err := db.ClaimWorkerJob(ctx, worker.ID, requestID, strings.Repeat(string(rune('c'+index)), 64), now)
			if err != nil {
				t.Errorf("claim %d: %v", index, err)
				return
			}
			if ok {
				mu.Lock()
				claims++
				mu.Unlock()
			}
		}(index)
	}
	wg.Wait()
	if claims != 1 {
		t.Fatalf("successful concurrent claims = %d, want 1", claims)
	}
}

func TestWorkerPauseAndRevocationInvalidateActiveJobs(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := createTestWorkerJob(t, ctx, db, owner, worker.ID, "pause")
	_, ok, err := db.ClaimWorkerJob(ctx, worker.ID, "pause-claim-request-0000000001", strings.Repeat("d", 64), now)
	if err != nil || !ok {
		t.Fatalf("claim before pause = %v, %v", ok, err)
	}
	event := AuditEvent{RequestID: "owner-pause-request-00000001", ActorSubject: owner, DeviceID: "owner-device",
		Action: "worker.pause", Target: worker.ID, Result: "success"}
	if _, err := db.SetWorkerState(ctx, owner, worker.ID, "paused", event); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, worker.ID, job.ID, "pause-complete-request-0001", strings.Repeat("d", 64), countWorkerText(job.InputText), now.Add(time.Second)); !errors.Is(err, ErrWorkerAuthenticationUnavailable) {
		t.Fatalf("paused worker completion error = %v", err)
	}
	queued, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(2*time.Second))
	if err != nil || queued.State != "queued" {
		t.Fatalf("paused job = %#v, %v", queued, err)
	}
	revokeEvent := AuditEvent{RequestID: "owner-revoke-request-0000001", ActorSubject: owner, DeviceID: "owner-device",
		Action: "worker.revoke", Target: worker.ID, Result: "success"}
	if _, err := db.SetWorkerState(ctx, owner, worker.ID, "revoked", revokeEvent); err != nil {
		t.Fatal(err)
	}
	revoked, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(3*time.Second))
	if err != nil || revoked.State != "cancelled" {
		t.Fatalf("revoked job = %#v, %v", revoked, err)
	}
}

func TestJobStatusCannotReconcileAnotherOwnersLease(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	otherOwner := "another-worker-job-owner"
	if err := db.PutUser(ctx, User{Subject: otherOwner, DisplayName: "Other owner"}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddRoleGrant(ctx, RoleGrant{UserSubject: otherOwner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	job := createTestWorkerJob(t, ctx, db, owner, worker.ID, "private")
	now := time.Now().UTC().Truncate(time.Second)
	if _, ok, err := db.ClaimWorkerJob(ctx, worker.ID, "cross-owner-claim-request-00001", strings.Repeat("e", 64), now); err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	if _, err := db.GetWorkerJob(ctx, otherOwner, worker.ID, job.ID, now.Add(3*time.Minute)); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("foreign status error = %v", err)
	}
	var state string
	if err := db.db.QueryRowContext(ctx, `SELECT state FROM worker_jobs WHERE job_id=?`, job.ID).Scan(&state); err != nil || state != "leased" {
		t.Fatalf("foreign status changed job state to %q, err=%v", state, err)
	}
}

func TestPausingWorkerFinalizesJobAtAttemptLimit(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	job := createTestWorkerJob(t, ctx, db, owner, worker.ID, "limited retries")
	now := time.Now().UTC().Truncate(time.Second)
	for attempt := 1; attempt <= MaxWorkerJobAttempts; attempt++ {
		_, ok, err := db.ClaimWorkerJob(ctx, worker.ID, fmt.Sprintf("pause-attempt-request-%08d", attempt), strings.Repeat(string(rune('f'-attempt)), 64),
			now.Add(time.Duration(attempt-1)*3*time.Minute))
		if err != nil || !ok {
			t.Fatalf("claim attempt %d = %v, %v", attempt, ok, err)
		}
	}
	if _, err := db.SetWorkerState(ctx, owner, worker.ID, "paused", AuditEvent{RequestID: "pause-exhausted-worker-request", ActorSubject: owner,
		DeviceID: "owner-device", Action: "worker.pause", Target: worker.ID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetWorkerJob(ctx, owner, worker.ID, job.ID, now.Add(7*time.Minute))
	if err != nil || stored.State != "failed" || stored.Attempt != MaxWorkerJobAttempts {
		t.Fatalf("paused exhausted job = %#v, %v", stored, err)
	}
	notifications, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "worker-job-failed" || notifications[0].SourceID != job.ID {
		t.Fatalf("paused exhausted pinned job notifications = %#v, %v", notifications, err)
	}
}

func TestWorkerJobCapacityAndInputBounds(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	for index := 0; index < MaxActiveWorkerJobs; index++ {
		createTestWorkerJob(t, ctx, db, owner, worker.ID, "small")
	}
	job := newTestWorkerJob(owner, worker.ID, "over limit")
	job.ID = "abcdefabcdefabcdefabcdefabcdefab"
	if _, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "capacity-request-00000001")); !errors.Is(err, ErrWorkerJobCapacity) {
		t.Fatalf("active capacity error = %v", err)
	}
	job = newTestWorkerJob(owner, worker.ID, strings.Repeat("a", MaxWorkerJobInputBytes+1))
	job.ID = "abcdefabcdefabcdefabcdefabcdefac"
	if _, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "oversize-request-00000001")); err == nil {
		t.Fatal("oversized input was accepted")
	}
}

func TestWorkerJobCreationRollsBackWhenAuditFails(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_worker_job_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='worker.job.create' BEGIN SELECT RAISE(FAIL,'injected job audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	job := newTestWorkerJob(owner, worker.ID, "must not persist")
	if _, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "job-create-audit-fail-0000001")); err == nil {
		t.Fatal("job was created without its audit row")
	}
	var count int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_jobs WHERE job_id=?`, job.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("job survived failed audit: count=%d err=%v", count, err)
	}
}

func TestWorkerPoolDispatchesToOneExplicitCandidateAndReturnsPrivateOwnerSummary(t *testing.T) {
	ctx := context.Background()
	db, owner, _ := openWorkerJobStore(t)
	defer db.Close()
	first := createWorkerPoolTestCandidate(t, db, owner, "pool-worker-a", 71)
	second := createWorkerPoolTestCandidate(t, db, owner, "pool-worker-b", 72)
	now := time.Now().UTC().Truncate(time.Second)
	job := newWorkerPoolTestJob(owner, "private pool text")
	created, err := db.CreateWorkerPoolJob(ctx, job, []string{second.ID, first.ID}, workerPoolJobAudit(owner, job.ID, "pool-create-request-0000001"))
	if err != nil {
		t.Fatal(err)
	}
	if created.RoutingMode != "pool" || created.State != "queued" || created.WorkerID != "" || len(created.CandidateIDs) != 2 ||
		created.CandidateIDs[0] != first.ID || created.CandidateIDs[1] != second.ID {
		t.Fatalf("created pool job = %#v", created)
	}
	claimed, ok, err := db.ClaimWorkerJob(ctx, second.ID, "pool-claim-second-request-0001", strings.Repeat("a", 64), now)
	if err != nil || !ok || claimed.ID != created.ID || claimed.RoutingMode != "pool" || claimed.WorkerID != second.ID || claimed.InputText != job.InputText {
		t.Fatalf("second candidate claim = %#v, %v, %v", claimed, ok, err)
	}
	if other, claimedAgain, err := db.ClaimWorkerJob(ctx, first.ID, "pool-claim-first-request-00001", strings.Repeat("b", 64), now); err != nil || claimedAgain || other.ID != "" {
		t.Fatalf("nonwinning candidate claim = %#v, %v, %v", other, claimedAgain, err)
	}
	result, err := workerjob.Compute(job.Type, job.InputText)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, second.ID, job.ID, "pool-complete-request-000001", strings.Repeat("a", 64), result, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	ownerView, err := db.GetWorkerPoolJob(ctx, owner, job.ID, now.Add(2*time.Second))
	if err != nil || ownerView.State != "succeeded" || ownerView.WorkerID != second.ID || ownerView.RoutingMode != "pool" ||
		ownerView.InputText != "" || ownerView.LeaseTokenHash != "" || ownerView.Result == nil || !workerjob.EqualResults(*ownerView.Result, result) ||
		len(ownerView.CandidateIDs) != 2 || ownerView.CandidateIDs[0] != first.ID || ownerView.CandidateIDs[1] != second.ID {
		t.Fatalf("owner pool summary = %#v, %v", ownerView, err)
	}
	events, err := db.ListAudit(ctx, 100)
	if err != nil || !hasWorkerJobAudit(events, "worker.job.pool.create") || !hasWorkerJobAudit(events, "worker.job.complete") {
		t.Fatal("pool create or successful completion audit is missing")
	}
}

func TestWorkerPoolExpiryReassignsLeaseAndRejectsStaleWorker(t *testing.T) {
	ctx := context.Background()
	db, owner, _ := openWorkerJobStore(t)
	defer db.Close()
	first := createWorkerPoolTestCandidate(t, db, owner, "pool-retry-a", 73)
	second := createWorkerPoolTestCandidate(t, db, owner, "pool-retry-b", 74)
	job := newWorkerPoolTestJob(owner, "repeatable fixed text")
	if _, err := db.CreateWorkerPoolJob(ctx, job, []string{first.ID, second.ID}, workerPoolJobAudit(owner, job.ID, "pool-retry-create-request-01")); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Second)
	firstHash := strings.Repeat("c", 64)
	if claimed, ok, err := db.ClaimWorkerJob(ctx, first.ID, "pool-retry-first-claim-000001", firstHash, start); err != nil || !ok || claimed.Attempt != 1 {
		t.Fatalf("first claim = %#v, %v, %v", claimed, ok, err)
	}
	secondClaimAt := start.Add(3 * time.Minute)
	if err := db.ReconcileExpiredWorkerJobs(ctx, secondClaimAt); err != nil {
		t.Fatal(err)
	}
	secondHash := strings.Repeat("d", 64)
	claimed, ok, err := db.ClaimWorkerJob(ctx, second.ID, "pool-retry-second-claim-00001", secondHash, secondClaimAt)
	if err != nil || !ok || claimed.ID != job.ID || claimed.Attempt != 2 || claimed.WorkerID != second.ID {
		t.Fatalf("retry claim = %#v, %v, %v", claimed, ok, err)
	}
	result, err := workerjob.Compute(job.Type, job.InputText)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, first.ID, job.ID, "pool-retry-stale-complete-01", firstHash, result, secondClaimAt.Add(time.Second)); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("stale first worker completion error = %v", err)
	}
	if err := db.CompleteWorkerJob(ctx, second.ID, job.ID, "pool-retry-valid-complete-01", secondHash, result, secondClaimAt.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetWorkerPoolJob(ctx, owner, job.ID, secondClaimAt.Add(3*time.Second))
	if err != nil || stored.State != "succeeded" || stored.Attempt != 2 || stored.WorkerID != second.ID || stored.InputText != "" {
		t.Fatalf("retried pool job = %#v, %v", stored, err)
	}
}

func TestWorkerPoolRetryCeilingFailsOnceAndNotifiesOwner(t *testing.T) {
	ctx := context.Background()
	db, owner, _ := openWorkerJobStore(t)
	defer db.Close()
	first := createWorkerPoolTestCandidate(t, db, owner, "pool-limit-a", 81)
	second := createWorkerPoolTestCandidate(t, db, owner, "pool-limit-b", 82)
	job := newWorkerPoolTestJob(owner, "bounded retry ceiling")
	if _, err := db.CreateWorkerPoolJob(ctx, job, []string{first.ID, second.ID}, workerPoolJobAudit(owner, job.ID, "pool-limit-create-request-01")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	workers := []Worker{first, second}
	for attempt := 1; attempt <= MaxWorkerJobAttempts; attempt++ {
		claimAt := now.Add(time.Duration(attempt-1) * 3 * time.Minute)
		worker := workers[(attempt-1)%len(workers)]
		_, claimed, err := db.ClaimWorkerJob(ctx, worker.ID, fmt.Sprintf("pool-limit-claim-request-%02d", attempt), strings.Repeat(string(rune('a'+attempt)), 64), claimAt)
		if err != nil || !claimed {
			t.Fatalf("attempt %d claim=%v err=%v", attempt, claimed, err)
		}
		if err := db.ReconcileExpiredWorkerJobs(ctx, claimAt.Add(3*time.Minute)); err != nil {
			t.Fatalf("attempt %d expiry: %v", attempt, err)
		}
	}
	failed, err := db.GetWorkerPoolJob(ctx, owner, job.ID, now.Add(10*time.Minute))
	if err != nil || failed.State != "failed" || failed.Attempt != MaxWorkerJobAttempts || failed.LeaseTokenHash != "" {
		t.Fatalf("exhausted pool job=%#v err=%v", failed, err)
	}
	if err := db.ReconcileExpiredWorkerJobs(ctx, now.Add(11*time.Minute)); err != nil {
		t.Fatal(err)
	}
	notifications, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(notifications) != 1 || notifications[0].SourceID != job.ID || notifications[0].Type != "worker-job-failed" {
		t.Fatalf("pool retry notifications=%#v err=%v", notifications, err)
	}
}

func TestWorkerPoolConcurrentCandidatesHaveExactlyOneLeaseWinner(t *testing.T) {
	ctx := context.Background()
	db, owner, _ := openWorkerJobStore(t)
	defer db.Close()
	first := createWorkerPoolTestCandidate(t, db, owner, "pool-race-a", 75)
	second := createWorkerPoolTestCandidate(t, db, owner, "pool-race-b", 76)
	job := newWorkerPoolTestJob(owner, "race-safe")
	if _, err := db.CreateWorkerPoolJob(ctx, job, []string{first.ID, second.ID}, workerPoolJobAudit(owner, job.ID, "pool-race-create-request-01")); err != nil {
		t.Fatal(err)
	}
	workers := []Worker{first, second}
	var wg sync.WaitGroup
	var successes atomic.Int32
	var failed atomic.Int32
	for index, worker := range workers {
		wg.Add(1)
		go func(index int, worker Worker) {
			defer wg.Done()
			_, claimed, err := db.ClaimWorkerJob(ctx, worker.ID, fmt.Sprintf("pool-race-claim-request-%02d", index), strings.Repeat(string(rune('a'+index)), 64), time.Now().UTC())
			if err != nil {
				failed.Add(1)
			} else if claimed {
				successes.Add(1)
			}
		}(index, worker)
	}
	wg.Wait()
	if failed.Load() != 0 || successes.Load() != 1 {
		t.Fatalf("concurrent pool claim outcomes: successes=%d failures=%d", successes.Load(), failed.Load())
	}
	var state, assignedWorkerID string
	if err := db.db.QueryRowContext(ctx, `SELECT state,worker_id FROM worker_jobs WHERE job_id=?`, job.ID).Scan(&state, &assignedWorkerID); err != nil || state != "leased" || assignedWorkerID != first.ID && assignedWorkerID != second.ID {
		t.Fatalf("winning pool assignment state=%q worker=%q err=%v", state, assignedWorkerID, err)
	}
}

func TestWorkerPoolRejectsBadCandidateSetsAndRollsBackFailedAudit(t *testing.T) {
	ctx := context.Background()
	db, owner, _ := openWorkerJobStore(t)
	defer db.Close()
	first := createWorkerPoolTestCandidate(t, db, owner, "pool-invalid-a", 77)
	second := createWorkerPoolTestCandidate(t, db, owner, "pool-invalid-b", 78)
	job := newWorkerPoolTestJob(owner, "validated text")
	for name, candidates := range map[string][]string{
		"only one": {first.ID}, "duplicate": {first.ID, first.ID}, "invalid id": {first.ID, "../worker"},
	} {
		job.ID = fmt.Sprintf("%032x", workerJobTestID.Add(1))
		if _, err := db.CreateWorkerPoolJob(ctx, job, candidates, workerPoolJobAudit(owner, job.ID, "pool-invalid-"+name+"-request")); err == nil {
			t.Errorf("%s candidate set was accepted", name)
		}
	}
	job.ID = fmt.Sprintf("%032x", workerJobTestID.Add(1))
	job.Type = WorkerJobCSVSummaryType
	job.InputText = "name\nvalue\n"
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_workers SET capabilities_json='["cpu.word-count"]' WHERE worker_id=?`, second.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateWorkerPoolJob(ctx, job, []string{first.ID, second.ID}, workerPoolJobAudit(owner, job.ID, "pool-incompatible-request-01")); !errors.Is(err, ErrWorkerJobIncompatible) {
		t.Fatalf("incompatible candidate error = %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_workers SET capabilities_json='["cpu.word-count","data.csv-summary","data.json-summary","data.log-summary","data.markdown-heading-summary"]' WHERE worker_id=?`, second.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER reject_pool_job_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='worker.job.pool.create' BEGIN SELECT RAISE(ABORT,'injected pool audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateWorkerPoolJob(ctx, job, []string{first.ID, second.ID}, workerPoolJobAudit(owner, job.ID, "pool-audit-failure-request-01")); err == nil {
		t.Fatal("pool job was created without its audit record")
	}
	var jobCount, candidateCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_jobs WHERE job_id=?`, job.ID).Scan(&jobCount); err != nil || jobCount != 0 {
		t.Fatalf("job survived audit failure: count=%d err=%v", jobCount, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_job_candidates WHERE job_id=?`, job.ID).Scan(&candidateCount); err != nil || candidateCount != 0 {
		t.Fatalf("candidates survived audit failure: count=%d err=%v", candidateCount, err)
	}
}

func TestWorkerPoolRejectsForeignAndPausedCandidatesAtCreation(t *testing.T) {
	ctx := context.Background()
	db, owner, _ := openWorkerJobStore(t)
	defer db.Close()
	local := createWorkerPoolTestCandidate(t, db, owner, "pool-owner-local", 85)
	if err := db.PutUser(ctx, User{Subject: "pool-foreign-owner", DisplayName: "Foreign owner"}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddRoleGrant(ctx, RoleGrant{UserSubject: "pool-foreign-owner", Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	foreign := createWorkerPoolTestCandidate(t, db, "pool-foreign-owner", "pool-owner-foreign", 86)
	job := newWorkerPoolTestJob(owner, "same household only")
	if _, err := db.CreateWorkerPoolJob(ctx, job, []string{local.ID, foreign.ID}, workerPoolJobAudit(owner, job.ID, "pool-cross-owner-create-request-1")); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("foreign candidate error=%v", err)
	}
	if _, err := db.SetWorkerState(ctx, owner, local.ID, "paused", workerAudit("pool-pause-before-create-01", owner, local.ID, "worker.pause")); err != nil {
		t.Fatal(err)
	}
	job.ID = fmt.Sprintf("%032x", workerJobTestID.Add(1))
	if _, err := db.CreateWorkerPoolJob(ctx, job, []string{local.ID, foreign.ID}, workerPoolJobAudit(owner, job.ID, "pool-paused-create-request-01")); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("paused candidate error=%v", err)
	}
}

func TestWorkerPoolPauseAndRevocationRespectRemainingCandidates(t *testing.T) {
	ctx := context.Background()
	db, owner, _ := openWorkerJobStore(t)
	defer db.Close()
	first := createWorkerPoolTestCandidate(t, db, owner, "pool-state-a", 79)
	second := createWorkerPoolTestCandidate(t, db, owner, "pool-state-b", 80)
	job := newWorkerPoolTestJob(owner, "state transition")
	if _, err := db.CreateWorkerPoolJob(ctx, job, []string{first.ID, second.ID}, workerPoolJobAudit(owner, job.ID, "pool-state-create-request-01")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	firstHash := strings.Repeat("e", 64)
	if _, ok, err := db.ClaimWorkerJob(ctx, first.ID, "pool-state-claim-first-000001", firstHash, now); err != nil || !ok {
		t.Fatalf("first worker claim: %v %v", ok, err)
	}
	if _, err := db.SetWorkerState(ctx, owner, first.ID, "paused", workerAudit("pool-pause-first-request-0001", owner, first.ID, "worker.pause")); err != nil {
		t.Fatal(err)
	}
	queued, err := db.GetWorkerPoolJob(ctx, owner, job.ID, now.Add(time.Second))
	if err != nil || queued.State != "queued" || queued.WorkerID != "" || queued.Attempt != 1 {
		t.Fatalf("pool job after claimant pause = %#v, %v", queued, err)
	}
	secondHash := strings.Repeat("f", 64)
	if claimed, ok, err := db.ClaimWorkerJob(ctx, second.ID, "pool-state-claim-second-00001", secondHash, now.Add(2*time.Second)); err != nil || !ok || claimed.Attempt != 2 {
		t.Fatalf("remaining active worker claim=%#v ok=%v err=%v", claimed, ok, err)
	}
	if _, err := db.SetWorkerState(ctx, owner, second.ID, "revoked", workerAudit("pool-revoke-second-request-01", owner, second.ID, "worker.revoke")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetWorkerState(ctx, owner, first.ID, "revoked", workerAudit("pool-revoke-first-request-001", owner, first.ID, "worker.revoke")); err != nil {
		t.Fatal(err)
	}
	failed, err := db.GetWorkerPoolJob(ctx, owner, job.ID, now.Add(3*time.Second))
	if err != nil || failed.State != "failed" || failed.LeaseTokenHash != "" {
		t.Fatalf("pool job after all candidates revoked = %#v, %v", failed, err)
	}
	notifications, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(notifications) != 1 || notifications[0].SourceID != job.ID {
		t.Fatalf("last-candidate revocation notifications=%#v err=%v", notifications, err)
	}
}

func TestWorkerPoolCancellationInvalidatesTheActiveLease(t *testing.T) {
	ctx := context.Background()
	db, owner, _ := openWorkerJobStore(t)
	defer db.Close()
	first := createWorkerPoolTestCandidate(t, db, owner, "pool-cancel-a", 83)
	second := createWorkerPoolTestCandidate(t, db, owner, "pool-cancel-b", 84)
	job := newWorkerPoolTestJob(owner, "cancelled after delivery")
	if _, err := db.CreateWorkerPoolJob(ctx, job, []string{first.ID, second.ID}, workerPoolJobAudit(owner, job.ID, "pool-cancel-create-request-01")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	leaseHash := strings.Repeat("9", 64)
	if _, claimed, err := db.ClaimWorkerJob(ctx, first.ID, "pool-cancel-claim-request-0001", leaseHash, now); err != nil || !claimed {
		t.Fatalf("pool claim=%v err=%v", claimed, err)
	}
	if err := db.CancelWorkerPoolJob(ctx, owner, job.ID, AuditEvent{RequestID: "pool-cancel-owner-request-0001", ActorSubject: owner,
		DeviceID: "owner-device", Action: "worker.job.pool.cancel", Target: job.ID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	result, err := workerjob.Compute(job.Type, job.InputText)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteWorkerJob(ctx, first.ID, job.ID, "pool-cancel-stale-complete-001", leaseHash, result, now.Add(time.Second)); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("cancelled lease completion error = %v", err)
	}
	stored, err := db.GetWorkerPoolJob(ctx, owner, job.ID, now.Add(2*time.Second))
	if err != nil || stored.State != "cancelled" || stored.LeaseTokenHash != "" || stored.InputText != "" {
		t.Fatalf("cancelled pool summary=%#v err=%v", stored, err)
	}
	events, err := db.ListAudit(ctx, 100)
	if err != nil || !hasWorkerJobAudit(events, "worker.job.pool.create") || !hasWorkerJobAudit(events, "worker.job.pool.cancel") || hasWorkerJobAudit(events, "worker.job.complete") {
		t.Fatalf("pool cancellation audit events=%#v err=%v", events, err)
	}
}

func TestWorkerJobRequiresCompatibleLinuxAgent(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openWorkerJobStore(t)
	defer db.Close()
	queued := createTestWorkerJob(t, ctx, db, owner, worker.ID, "compatibility")
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_workers SET capabilities_json='["cpu.generic"]' WHERE worker_id=?`, worker.ID); err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := db.ClaimWorkerJob(ctx, worker.ID, "claim-incompatible-agent-request-01", strings.Repeat("a", 64), time.Now()); !errors.Is(err, ErrWorkerAuthenticationUnavailable) || claimed {
		t.Fatalf("incompatible worker claim = %v, %v", claimed, err)
	}
	job := newTestWorkerJob(owner, worker.ID, "compatibility")
	if _, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "job-create-incompatible-worker-01")); !errors.Is(err, ErrWorkerJobIncompatible) {
		t.Fatalf("incompatible worker error = %v", err)
	}
	stored, err := db.GetWorkerJob(ctx, owner, worker.ID, queued.ID, time.Now())
	if err != nil || stored.State != "queued" {
		t.Fatalf("incompatible worker changed queued job: %#v, %v", stored, err)
	}
}

func openWorkerJobStore(t *testing.T) (*Store, string, Worker) {
	t.Helper()
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "worker-jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	owner := "worker-job-owner"
	if err := db.PutUser(ctx, User{Subject: owner, DisplayName: "Owner"}); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.AddRoleGrant(ctx, RoleGrant{UserSubject: owner, Role: "owner"}); err != nil {
		db.Close()
		t.Fatal(err)
	}
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	workerID := "worker-job-host"
	code := strings.Repeat("a", 64)
	if err := db.CreateWorkerPairing(ctx, owner, workerID, code, time.Now().Add(time.Minute), AuditEvent{
		RequestID: "worker-pair-create-request-0001", ActorSubject: owner, DeviceID: "owner-device", Action: "worker.pairing.issue", Target: workerID, Result: "success",
	}); err != nil {
		db.Close()
		t.Fatal(err)
	}
	worker := Worker{ID: workerID, Label: "Job host", Platform: "linux", Capabilities: []string{"cpu.word-count", "data.csv-summary", "data.json-summary", "data.log-summary", "data.markdown-heading-summary"},
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey)}
	registered, err := db.RedeemWorkerPairing(ctx, code, worker, AuditEvent{
		RequestID: "worker-pair-redeem-request-001", Action: "worker.pairing.redeem", Target: workerID, Result: "success",
	})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	return db, owner, registered
}

func countWorkerText(value string) WorkerJobResult {
	result, err := workerjob.Compute(WorkerJobWordCountType, value)
	if err != nil {
		panic(err)
	}
	return result
}

func createTestWorkerJob(t *testing.T, ctx context.Context, db *Store, owner, workerID, input string) WorkerJob {
	t.Helper()
	job := newTestWorkerJob(owner, workerID, input)
	created, err := db.CreateWorkerJob(ctx, job, jobAudit(owner, job.ID, "job-create-request-"+job.ID))
	if err != nil {
		t.Fatal(err)
	}
	return created
}

func newTestWorkerJob(owner, workerID, input string) WorkerJob {
	return WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner, WorkerID: workerID,
		Type: WorkerJobWordCountType, InputText: input, State: "queued"}
}

func jobAudit(owner, jobID, requestID string) AuditEvent {
	return AuditEvent{RequestID: requestID, ActorSubject: owner, DeviceID: "owner-device", Action: "worker.job.create", Target: jobID, Result: "success"}
}

func workerPoolJobAudit(owner, jobID, requestID string) AuditEvent {
	return AuditEvent{RequestID: requestID, ActorSubject: owner, DeviceID: "owner-device", Action: "worker.job.pool.create", Target: jobID, Result: "success"}
}

func newWorkerPoolTestJob(owner, input string) WorkerJob {
	return WorkerJob{ID: fmt.Sprintf("%032x", workerJobTestID.Add(1)), OwnerSubject: owner,
		RoutingMode: "pool", Type: WorkerJobWordCountType, InputText: input, State: "queued"}
}

func createWorkerPoolTestCandidate(t *testing.T, db *Store, owner, workerID string, seed byte) Worker {
	t.Helper()
	createTestWorker(t, db, owner, workerID, "pool-pairing-"+workerID, int(seed))
	capabilities, err := json.Marshal([]string{"cpu.word-count", "data.csv-summary", "data.json-summary", "data.log-summary", "data.markdown-heading-summary"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(context.Background(), `UPDATE homeos_workers SET capabilities_json=? WHERE worker_id=?`, string(capabilities), workerID); err != nil {
		t.Fatal(err)
	}
	updated, err := db.GetWorkerForAuthentication(context.Background(), workerID)
	if err != nil {
		t.Fatal(err)
	}
	return updated
}

var workerJobTestID atomic.Uint64

func TestWorkerJobCapabilityRequiresQualifiedPlatform(t *testing.T) {
	typesAndLabels := []struct{ jobType, label string }{
		{WorkerJobWordCountType, "cpu.word-count"}, {WorkerJobCSVSummaryType, "data.csv-summary"},
		{WorkerJobJSONSummaryType, "data.json-summary"}, {WorkerJobLogSummaryType, "data.log-summary"},
		{WorkerJobMarkdownHeadingSummaryType, "data.markdown-heading-summary"},
	}
	for _, platform := range []string{"linux", "windows"} {
		for _, item := range typesAndLabels {
			worker := Worker{Platform: platform, Capabilities: []string{item.label}}
			if !workerSupportsJobType(worker, item.jobType) {
				t.Errorf("qualified platform %q with %q was not eligible for %q", platform, item.label, item.jobType)
			}
			worker.Capabilities = []string{"wrong-label"}
			if workerSupportsJobType(worker, item.jobType) {
				t.Errorf("platform %q accepted a mismatched label for %q", platform, item.jobType)
			}
		}
	}
	for _, platform := range []string{"macos", "android", "unknown"} {
		for _, item := range typesAndLabels {
			worker := Worker{Platform: platform, Capabilities: []string{item.label}}
			if workerSupportsJobType(worker, item.jobType) {
				t.Errorf("unqualified platform %q was eligible for %q", platform, item.jobType)
			}
		}
	}
}

func hasWorkerJobAudit(events []AuditEvent, action string) bool {
	for _, event := range events {
		if event.Action == action {
			return true
		}
	}
	return false
}
