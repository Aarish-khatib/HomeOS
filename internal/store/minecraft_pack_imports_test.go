package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMinecraftPackSelectionWithNoOptionalFilesUsesArray(t *testing.T) {
	paths, payload, digest, err := canonicalMinecraftPackSelection([]string{})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if paths == nil || string(payload) != `{"selectedOptionalPaths":[]}` || digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("empty selection was not canonicalized as an array: paths=%#v payload=%s digest=%s", paths, payload, digest)
	}
}

func enableMinecraftPackImport(t *testing.T, db *Store, worker *Worker) {
	t.Helper()
	caps := []string{"minecraft.client", MinecraftPackImportWorkerCapability}
	data, _ := json.Marshal(caps)
	if _, err := db.db.Exec(`UPDATE homeos_workers SET capabilities_json=? WHERE worker_id=?`, string(data), worker.ID); err != nil {
		t.Fatal(err)
	}
	worker.Capabilities = caps
}

func packAudit(owner, target, requestID, action string) AuditEvent {
	return AuditEvent{RequestID: requestID, ActorSubject: owner, DeviceID: "owner-device", Action: action, Target: target, Result: "success"}
}

func testPackInput(now time.Time, upload MinecraftPackUpload, report MinecraftPackReport, selection MinecraftPackSelection) minecraftClientPackImportInput {
	instance := newMinecraftClientInstallInput(now)
	return minecraftClientPackImportInput{
		InstanceID: instance.InstanceID, ExpectedUpdatedAt: instance.ExpectedUpdatedAt, Instance: instance.Instance,
		UploadID: upload.ID, ArchiveSHA256: upload.ArchiveSHA256, ReportID: report.ID, ReportSHA256: report.ReportSHA256,
		SelectionID: selection.ID, SelectionSHA256: selection.SelectionSHA256,
	}
}

func TestMinecraftPackImportResourcesAndJobLifecycle(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	enableMinecraftPackImport(t, db, &worker)
	now := time.Now().UTC().Truncate(time.Second)
	archiveDigest := strings.Repeat("a", 64)
	upload := MinecraftPackUpload{ID: strings.Repeat("u", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: "pack-upload-request-001", ArchiveSHA256: archiveDigest, ArchiveSize: 1234, ExpiresAt: now.Add(24 * time.Hour)}
	createdUpload, created, err := db.CreateMinecraftPackUpload(ctx, upload, packAudit(owner, upload.ID, "pack-upload-audit-request-001", "minecraft.pack.upload.create"))
	if err != nil || !created || createdUpload.CreatedAt.IsZero() || createdUpload.ID != upload.ID {
		t.Fatalf("create upload=%#v created=%v err=%v", createdUpload, created, err)
	}
	replay := upload
	replay.ID = strings.Repeat("v", 32)
	replayedUpload, created, err := db.CreateMinecraftPackUpload(ctx, replay, packAudit(owner, replay.ID, "pack-upload-audit-request-002", "minecraft.pack.upload.create"))
	if err != nil || created || replayedUpload.ID != upload.ID {
		t.Fatalf("replay upload=%#v created=%v err=%v", replayedUpload, created, err)
	}
	if _, err := db.GetMinecraftPackUpload(ctx, "foreign-owner", worker.ID, upload.ID, now); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("foreign upload read error=%v", err)
	}

	reportJSON := json.RawMessage(`{"formatVersion":1,"game":"minecraft","versionId":"test-pack","name":"Test Pack","dependencies":{"minecraft":"1.21.1"},"files":[],"overrides":[]}`)
	report := MinecraftPackReport{ID: strings.Repeat("r", 32), OwnerSubject: owner, WorkerID: worker.ID, UploadID: upload.ID,
		ArchiveSHA256: archiveDigest, ReportJSON: reportJSON, RequestKey: "pack-report-request-001", ExpiresAt: now.Add(20 * time.Hour)}
	createdReport, created, err := db.CreateMinecraftPackReport(ctx, report, packAudit(owner, report.ID, "pack-report-audit-request-001", "minecraft.pack.report.create"))
	if err != nil || !created || createdReport.ReportSHA256 == "" {
		t.Fatalf("create report=%#v created=%v err=%v", createdReport, created, err)
	}
	gotReport, err := db.GetMinecraftPackReport(ctx, owner, worker.ID, report.ID, now)
	if err != nil || string(gotReport.ReportJSON) != string(reportJSON) || gotReport.ReportSHA256 != createdReport.ReportSHA256 {
		t.Fatalf("get report=%#v err=%v", gotReport, err)
	}
	if _, err := db.GetMinecraftPackReport(ctx, "foreign-owner", worker.ID, report.ID, now); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("foreign report read error=%v", err)
	}

	selection := MinecraftPackSelection{ID: strings.Repeat("s", 32), OwnerSubject: owner, WorkerID: worker.ID, UploadID: upload.ID,
		ArchiveSHA256: archiveDigest, ReportID: report.ID, ReportSHA256: createdReport.ReportSHA256,
		SelectedOptionalPaths: []string{"mods/z.jar", "mods/a.jar"}, RequestKey: "pack-selection-request-001", ExpiresAt: now.Add(19 * time.Hour)}
	createdSelection, created, err := db.CreateMinecraftPackSelection(ctx, selection,
		packAudit(owner, selection.ID, "pack-selection-audit-request-001", "minecraft.pack.selection.create"))
	if err != nil || !created || len(createdSelection.SelectedOptionalPaths) != 2 || createdSelection.SelectedOptionalPaths[0] != "mods/a.jar" || createdSelection.SelectionSHA256 == "" {
		t.Fatalf("create selection=%#v created=%v err=%v", createdSelection, created, err)
	}
	gotSelection, err := db.GetMinecraftPackSelection(ctx, owner, worker.ID, selection.ID, now)
	if err != nil || gotSelection.SelectionSHA256 != createdSelection.SelectionSHA256 || gotSelection.SelectedOptionalPaths[0] != "mods/a.jar" {
		t.Fatalf("get selection=%#v err=%v", gotSelection, err)
	}

	input := testPackInput(now, createdUpload, createdReport, createdSelection)
	rawInput, _ := json.Marshal(input)
	job := MinecraftClientJob{ID: strings.Repeat("j", 32), OwnerSubject: owner, WorkerID: worker.ID, RequestKey: "pack-import-request-001",
		Type: MinecraftClientImportModrinthPack, Input: rawInput}
	createdJob, err := db.CreateMinecraftClientJob(ctx, job, packAudit(owner, job.ID, "pack-import-audit-request-001", "minecraft.client.job.create"))
	if err != nil || createdJob.State != "queued" || len(createdJob.Input) > MaxMinecraftClientJobInputBytes {
		t.Fatalf("create import job=%#v err=%v", createdJob, err)
	}
	leaseHash := strings.Repeat("c", 64)
	claimed, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "pack-import-claim-request-001", leaseHash, now)
	if err != nil || !ok || claimed.ID != job.ID || claimed.Type != MinecraftClientImportModrinthPack {
		t.Fatalf("claim=%#v ok=%v err=%v", claimed, ok, err)
	}
	workerJob, err := db.GetMinecraftClientJobForWorker(ctx, worker.ID, job.ID, "pack-import-input-request-01", leaseHash, now.Add(time.Second))
	if err != nil || workerJob.ID != job.ID || len(workerJob.Input) == 0 {
		t.Fatalf("worker input=%#v err=%v", workerJob, err)
	}
	if _, err := db.GetMinecraftClientJobForWorker(ctx, worker.ID, job.ID, "pack-import-input-request-02", strings.Repeat("d", 64), now.Add(2*time.Second)); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("wrong lease worker read error=%v", err)
	}
	result, _ := json.Marshal(minecraftClientPackImportResult{Status: "imported", InstanceID: input.InstanceID,
		ArchiveSHA256: input.ArchiveSHA256, ReportID: input.ReportID, SelectionSHA256: input.SelectionSHA256,
		Files: 4, Bytes: 1234, CompletedAt: now.Add(3 * time.Second).Format(time.RFC3339Nano)})
	event := packAudit(owner, job.ID, "pack-import-complete-request-01", "minecraft.client.job.complete")
	event.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, job.ID, event.RequestID, leaseHash, result, now.Add(3*time.Second), event); err != nil {
		t.Fatal(err)
	}
	gotJob, err := db.GetMinecraftClientJob(ctx, owner, job.ID)
	if err != nil || gotJob.State != "succeeded" || len(gotJob.Result) == 0 || gotJob.Type != MinecraftClientImportModrinthPack {
		t.Fatalf("completed job=%#v err=%v", gotJob, err)
	}
}

func TestMinecraftPackSelectionRejectsUnboundReportAndUnsafePaths(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	enableMinecraftPackImport(t, db, &worker)
	now := time.Now().UTC().Truncate(time.Second)
	upload := MinecraftPackUpload{ID: strings.Repeat("u", 32), OwnerSubject: owner, WorkerID: worker.ID, RequestKey: "pack-u-unsafe-01",
		ArchiveSHA256: strings.Repeat("a", 64), ArchiveSize: 2, ExpiresAt: now.Add(time.Hour)}
	if _, _, err := db.CreateMinecraftPackUpload(ctx, upload, packAudit(owner, upload.ID, "pack-u-unsafe-audit-01", "minecraft.pack.upload.create")); err != nil {
		t.Fatal(err)
	}
	selection := MinecraftPackSelection{ID: strings.Repeat("s", 32), OwnerSubject: owner, WorkerID: worker.ID, UploadID: upload.ID,
		ArchiveSHA256: upload.ArchiveSHA256, ReportID: strings.Repeat("r", 32), ReportSHA256: strings.Repeat("b", 64),
		SelectedOptionalPaths: []string{"mods/valid.jar"}, RequestKey: "pack-s-unbound-001", ExpiresAt: now.Add(time.Minute)}
	if _, _, err := db.CreateMinecraftPackSelection(ctx, selection, packAudit(owner, selection.ID, "pack-s-unbound-audit-01", "minecraft.pack.selection.create")); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("selection without report error=%v", err)
	}
	selection.ID = strings.Repeat("t", 32)
	selection.RequestKey = "pack-s-unsafe-001"
	selection.SelectedOptionalPaths = []string{"../escape.jar"}
	if _, _, err := db.CreateMinecraftPackSelection(ctx, selection, packAudit(owner, selection.ID, "pack-s-unsafe-audit-01", "minecraft.pack.selection.create")); err == nil {
		t.Fatal("traversal optional path was accepted")
	}
}

func TestMinecraftPackImportMigrationPreservesV22CancellationAndIndexes(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	enableMinecraftPackImport(t, db, &worker)
	now := time.Now().UTC().Truncate(time.Second)
	upload := MinecraftPackUpload{ID: strings.Repeat("u", 32), OwnerSubject: owner, WorkerID: worker.ID, RequestKey: "pack-mig-upload-001",
		ArchiveSHA256: strings.Repeat("a", 64), ArchiveSize: 4, ExpiresAt: now.Add(24 * time.Hour)}
	createdUpload, _, err := db.CreateMinecraftPackUpload(ctx, upload, packAudit(owner, upload.ID, "pack-mig-upload-audit1", "minecraft.pack.upload.create"))
	if err != nil {
		t.Fatal(err)
	}
	report := MinecraftPackReport{ID: strings.Repeat("r", 32), OwnerSubject: owner, WorkerID: worker.ID, UploadID: upload.ID,
		ArchiveSHA256: upload.ArchiveSHA256, ReportJSON: json.RawMessage(`{"formatVersion":1}`), RequestKey: "pack-mig-report-001", ExpiresAt: now.Add(20 * time.Hour)}
	createdReport, _, err := db.CreateMinecraftPackReport(ctx, report, packAudit(owner, report.ID, "pack-mig-report-audit1", "minecraft.pack.report.create"))
	if err != nil {
		t.Fatal(err)
	}
	selection := MinecraftPackSelection{ID: strings.Repeat("s", 32), OwnerSubject: owner, WorkerID: worker.ID, UploadID: upload.ID,
		ArchiveSHA256: upload.ArchiveSHA256, ReportID: report.ID, ReportSHA256: createdReport.ReportSHA256,
		RequestKey: "pack-mig-selection-001", ExpiresAt: now.Add(18 * time.Hour)}
	createdSelection, _, err := db.CreateMinecraftPackSelection(ctx, selection, packAudit(owner, selection.ID, "pack-mig-select-audit1", "minecraft.pack.selection.create"))
	if err != nil {
		t.Fatal(err)
	}
	input := testPackInput(now, createdUpload, createdReport, createdSelection)
	raw, _ := json.Marshal(input)
	job := MinecraftClientJob{ID: strings.Repeat("m", 32), OwnerSubject: owner, WorkerID: worker.ID, RequestKey: "pack-mig-job-request1", Type: MinecraftClientImportModrinthPack, Input: raw}
	createdJob, err := db.CreateMinecraftClientJob(ctx, job, packAudit(owner, job.ID, "pack-mig-job-audit001", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "pack-mig-claim-request01", strings.Repeat("c", 64), now); err != nil || !ok {
		t.Fatalf("claim=%v err=%v", ok, err)
	}
	if _, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, createdJob.ID, packAudit(owner, createdJob.ID, "pack-mig-cancel-request1", "minecraft.client.job.cancel")); err != nil {
		t.Fatal(err)
	}
	var path string
	if err := db.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(new(int), new(string), &path); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE schema_migrations SET version=22`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	got, err := migrated.GetMinecraftClientJob(ctx, owner, job.ID)
	if err != nil || got.State != "leased" || !got.CancelRequested || got.Type != MinecraftClientImportModrinthPack {
		t.Fatalf("v22 leased/cancelled job=%#v err=%v", got, err)
	}
	for _, index := range []string{"minecraft_client_jobs_claim_idx", "minecraft_client_jobs_owner_idx", "minecraft_pack_uploads_expiry_idx", "minecraft_pack_reports_expiry_idx", "minecraft_pack_selections_expiry_idx"} {
		var count int
		if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, index).Scan(&count); err != nil || count != 1 {
			t.Fatalf("index %s count=%d err=%v", index, count, err)
		}
	}
}

func TestMinecraftPackCleanupRemovesOnlyUnreferencedExpiredResources(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	enableMinecraftPackImport(t, db, &worker)
	now := time.Now().UTC().Truncate(time.Second)
	upload := MinecraftPackUpload{ID: strings.Repeat("u", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: "pack-cleanup-upload-01", ArchiveSHA256: strings.Repeat("a", 64), ArchiveSize: 12, ExpiresAt: now.Add(time.Hour)}
	createdUpload, _, err := db.CreateMinecraftPackUpload(ctx, upload, packAudit(owner, upload.ID, "pack-cleanup-upload-audit", "minecraft.pack.upload.create"))
	if err != nil {
		t.Fatal(err)
	}
	report := MinecraftPackReport{ID: strings.Repeat("r", 32), OwnerSubject: owner, WorkerID: worker.ID, UploadID: upload.ID,
		ArchiveSHA256: upload.ArchiveSHA256, ReportJSON: json.RawMessage(`{"formatVersion":1}`), RequestKey: "pack-cleanup-report-01", ExpiresAt: now.Add(50 * time.Minute)}
	createdReport, _, err := db.CreateMinecraftPackReport(ctx, report, packAudit(owner, report.ID, "pack-cleanup-report-audit", "minecraft.pack.report.create"))
	if err != nil {
		t.Fatal(err)
	}
	selection := MinecraftPackSelection{ID: strings.Repeat("s", 32), OwnerSubject: owner, WorkerID: worker.ID, UploadID: upload.ID,
		ArchiveSHA256: upload.ArchiveSHA256, ReportID: report.ID, ReportSHA256: createdReport.ReportSHA256,
		SelectedOptionalPaths: []string{"mods/optional.jar"}, RequestKey: "pack-cleanup-selection-01", ExpiresAt: now.Add(40 * time.Minute)}
	createdSelection, _, err := db.CreateMinecraftPackSelection(ctx, selection, packAudit(owner, selection.ID, "pack-cleanup-selection-audit", "minecraft.pack.selection.create"))
	if err != nil {
		t.Fatal(err)
	}
	input := testPackInput(now, createdUpload, createdReport, createdSelection)
	raw, _ := json.Marshal(input)
	job := MinecraftClientJob{ID: strings.Repeat("j", 32), OwnerSubject: owner, WorkerID: worker.ID, RequestKey: "pack-cleanup-import-01", Type: MinecraftClientImportModrinthPack, Input: raw}
	if _, err := db.CreateMinecraftClientJob(ctx, job, packAudit(owner, job.ID, "pack-cleanup-job-audit", "minecraft.client.job.create")); err != nil {
		t.Fatal(err)
	}
	cleanup, err := db.CleanupExpiredMinecraftPackResources(ctx, now.Add(2*time.Hour))
	if err != nil || len(cleanup.UploadIDs)+len(cleanup.ReportIDs)+len(cleanup.SelectionIDs) != 0 ||
		len(cleanup.RetainedUploadIDs) != 1 || cleanup.RetainedUploadIDs[0] != upload.ID {
		t.Fatalf("referenced resource cleanup=%#v err=%v", cleanup, err)
	}
	if _, err := db.GetMinecraftPackUpload(ctx, owner, worker.ID, upload.ID, now); err != nil {
		t.Fatalf("upload metadata disappeared while job referenced it: %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM minecraft_client_jobs WHERE job_id=?`, job.ID); err != nil {
		t.Fatal(err)
	}
	cleanup, err = db.CleanupExpiredMinecraftPackResources(ctx, now.Add(2*time.Hour))
	if err != nil || len(cleanup.UploadIDs) != 1 || cleanup.UploadIDs[0] != upload.ID || len(cleanup.ReportIDs) != 1 ||
		cleanup.ReportIDs[0] != report.ID || len(cleanup.SelectionIDs) != 1 || cleanup.SelectionIDs[0] != selection.ID || len(cleanup.RetainedUploadIDs) != 0 {
		t.Fatalf("unreferenced cleanup=%#v err=%v", cleanup, err)
	}
	if _, err := db.GetMinecraftPackUpload(ctx, owner, worker.ID, upload.ID, now.Add(2*time.Hour)); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("cleaned upload read error=%v", err)
	}
}

func TestMinecraftPackUploadQuotaAndReplaySafeCleanup(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	enableMinecraftPackImport(t, db, &worker)
	now := time.Now().UTC().Truncate(time.Second)
	var first MinecraftPackUpload
	for i := 0; i < MaxMinecraftPackUploadsPerOwner; i++ {
		suffix := string(rune('a' + i))
		upload := MinecraftPackUpload{ID: strings.Repeat(string(rune('u'+i)), 32), OwnerSubject: owner, WorkerID: worker.ID,
			RequestKey: "pack-quota-upload-" + suffix, ArchiveSHA256: strings.Repeat(suffix, 64),
			ArchiveSize: 1 << 30, ExpiresAt: now.Add(24 * time.Hour)}
		created, didCreate, err := db.CreateMinecraftPackUpload(ctx, upload,
			packAudit(owner, upload.ID, "pack-quota-audit-"+suffix, "minecraft.pack.upload.create"))
		if err != nil || !didCreate {
			t.Fatalf("create quota upload %d = %#v, created=%v, err=%v", i, created, didCreate, err)
		}
		if i == 0 {
			first = created
		}
	}
	tooMany := MinecraftPackUpload{ID: strings.Repeat("z", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: "pack-quota-upload-fifth", ArchiveSHA256: strings.Repeat("f", 64), ArchiveSize: 1, ExpiresAt: now.Add(24 * time.Hour)}
	if _, _, err := db.CreateMinecraftPackUpload(ctx, tooMany,
		packAudit(owner, tooMany.ID, "pack-quota-audit-fifth", "minecraft.pack.upload.create")); !errors.Is(err, ErrWorkerJobCapacity) {
		t.Fatalf("fifth retained upload error=%v", err)
	}
	retry := MinecraftPackUpload{ID: strings.Repeat("x", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: first.RequestKey, ArchiveSHA256: first.ArchiveSHA256, ArchiveSize: first.ArchiveSize, ExpiresAt: now.Add(24 * time.Hour)}
	replayed, didCreate, err := db.CreateMinecraftPackUpload(ctx, retry,
		packAudit(owner, retry.ID, "pack-quota-audit-retry", "minecraft.pack.upload.create"))
	if err != nil || didCreate || replayed.ID != first.ID {
		t.Fatalf("idempotent retry = %#v created=%v err=%v", replayed, didCreate, err)
	}
	cleanup, err := db.CleanupExpiredMinecraftPackResources(ctx, now.Add(12*time.Hour))
	if err != nil || len(cleanup.UploadIDs) != 0 || len(cleanup.RetainedUploadIDs) != MaxMinecraftPackUploadsPerOwner {
		t.Fatalf("cleanup removed live uploads: %#v err=%v", cleanup, err)
	}
	if len(cleanup.RetainedUploadIDs) == 0 || cleanup.RetainedUploadIDs[0] != first.ID {
		t.Fatalf("retained upload list omitted persisted archive %q: %#v", first.ID, cleanup.RetainedUploadIDs)
	}
	if got, err := db.GetMinecraftPackUpload(ctx, owner, worker.ID, first.ID, now.Add(12*time.Hour)); err != nil || got.ID != first.ID {
		t.Fatalf("persisted retry archive was removed: %#v err=%v", got, err)
	}
}
