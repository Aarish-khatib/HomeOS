package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDataRetentionPreviewApplyDeletesOnlyExpiredSelectedRows(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	seedDataRetentionRows(t, db, now)

	preview, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-create-request-0001",
		[]DataRetentionClass{DataRetentionWorkerJobs, DataRetentionResource, DataRetentionNotifications}, now,
		AuditEvent{RequestID: "retention-preview-audit-0001", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil {
		t.Fatal(err)
	}
	if preview.PolicyRevision != DataRetentionPolicyRevision || len(preview.Counts) != 3 || preview.Confirmation != dataRetentionConfirmation(preview.ID) {
		t.Fatalf("preview = %#v", preview)
	}
	for _, count := range preview.Counts {
		if count.ExpectedCount != 1 {
			t.Fatalf("preview count for %s = %d, want one expired row", count.Class, count.ExpectedCount)
		}
	}
	// Preview is non-mutating and replays the original snapshot on the same key.
	if count := retentionRowCount(t, db, "notifications"); count != 2 {
		t.Fatalf("notification rows after preview = %d", count)
	}
	replayed, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-create-request-0001",
		[]DataRetentionClass{DataRetentionNotifications, DataRetentionResource, DataRetentionWorkerJobs}, now.Add(time.Minute),
		AuditEvent{RequestID: "retention-preview-replay-0001", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil || replayed.ID != preview.ID || !replayed.ExpiresAt.Equal(preview.ExpiresAt) {
		t.Fatalf("preview replay = %#v, %v", replayed, err)
	}
	if _, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-create-request-0001",
		[]DataRetentionClass{DataRetentionNotifications}, now,
		AuditEvent{RequestID: "retention-preview-conflict-0001", ActorSubject: "owner-a", DeviceID: "owner-device"}); !errors.Is(err, ErrDataRetentionConflict) {
		t.Fatalf("changed preview body error = %v", err)
	}

	result, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-apply-request-0001", preview.ID,
		preview.Confirmation, now.Add(time.Minute), AuditEvent{RequestID: "retention-apply-audit-0001", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil || result.Status != "applied" || result.AppliedAt == nil {
		t.Fatalf("apply = %#v, %v", result, err)
	}
	for _, count := range result.Counts {
		if count.DeletedCount != 1 {
			t.Fatalf("deleted count for %s = %d", count.Class, count.DeletedCount)
		}
	}
	if got := retentionRowCount(t, db, "notifications"); got != 1 {
		t.Fatalf("notification rows after apply = %d, want one recent row", got)
	}
	if got := retentionRowCount(t, db, "resource_samples"); got != 1 {
		t.Fatalf("resource rows after apply = %d, want one recent row", got)
	}
	if got := retentionRowCount(t, db, "worker_jobs WHERE state='succeeded'"); got != 0 {
		t.Fatalf("expired terminal worker rows after apply = %d", got)
	}
	if got := retentionRowCount(t, db, "worker_jobs WHERE state='queued'"); got != 1 {
		t.Fatalf("queued worker rows after apply = %d, want one", got)
	}
	var auditCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='data.retention.apply' AND target=? AND result='success'`, preview.ID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("retention audit count = %d, %v", auditCount, err)
	}

	// Same-key replay returns the committed result without repeating deletion.
	replayedResult, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-apply-request-0001", preview.ID,
		preview.Confirmation, now.Add(2*time.Minute), AuditEvent{RequestID: "retention-apply-replay-0001", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil || replayedResult.Status != "applied" || replayedResult.PreviewID != result.PreviewID {
		t.Fatalf("apply replay = %#v, %v", replayedResult, err)
	}
	secondPreview, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-second-preview-create-1",
		[]DataRetentionClass{DataRetentionResource}, now,
		AuditEvent{RequestID: "retention-second-preview-audit-01", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-apply-request-0001", secondPreview.ID,
		secondPreview.Confirmation, now.Add(2*time.Minute), AuditEvent{RequestID: "retention-apply-conflict-aud-01", ActorSubject: "owner-a", DeviceID: "owner-device"}); !errors.Is(err, ErrDataRetentionConflict) {
		t.Fatalf("apply idempotency key/body mismatch = %v", err)
	}
	if _, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-apply-request-0001", preview.ID,
		"DELETE EXPIRED DATA 00000000000000000000000000000000", now.Add(2*time.Minute), AuditEvent{RequestID: "retention-apply-bad-replay-001", ActorSubject: "owner-a", DeviceID: "owner-device"}); !errors.Is(err, ErrDataRetentionInvalid) {
		t.Fatalf("wrong confirmation error = %v", err)
	}
}

func TestDataRetentionRejectsStaleCrossDeviceExpiredAndInvalidRequests(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	seedDataRetentionRows(t, db, now)
	if _, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-invalid-duplicate-01",
		[]DataRetentionClass{DataRetentionNotifications, DataRetentionNotifications}, now,
		AuditEvent{RequestID: "retention-invalid-audit-0001", ActorSubject: "owner-a", DeviceID: "owner-device"}); !errors.Is(err, ErrDataRetentionInvalid) {
		t.Fatalf("duplicate classes error = %v", err)
	}
	preview, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-stale-create-0001",
		[]DataRetentionClass{DataRetentionNotifications}, now,
		AuditEvent{RequestID: "retention-stale-preview-0001", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "other-device", "retention-cross-device-0001", preview.ID,
		preview.Confirmation, now.Add(time.Minute), AuditEvent{RequestID: "retention-cross-device-audit-01", ActorSubject: "owner-a", DeviceID: "other-device"}); !errors.Is(err, ErrDataRetentionNotFound) {
		t.Fatalf("cross-device apply error = %v", err)
	}
	// A newly inserted expired row changes the count; the stale apply consumes
	// the preview but leaves both rows untouched.
	if _, err := db.db.ExecContext(ctx, `INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at)
		VALUES(?,?,?,?,?)`, strings.Repeat("a", 32), "owner-b", "worker-job-failed", strings.Repeat("b", 32), timestamp(now.Add(-100*24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	stale, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-stale-apply-0001", preview.ID,
		preview.Confirmation, now.Add(time.Minute), AuditEvent{RequestID: "retention-stale-apply-audit-01", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if !errors.Is(err, ErrDataRetentionStale) || stale.Status != "stale" || retentionRowCount(t, db, "notifications") != 3 {
		t.Fatalf("stale apply = %#v, %v; notification rows=%d", stale, err, retentionRowCount(t, db, "notifications"))
	}
	if _, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-stale-new-key-0001", preview.ID,
		preview.Confirmation, now.Add(2*time.Minute), AuditEvent{RequestID: "retention-stale-reuse-audit-01", ActorSubject: "owner-a", DeviceID: "owner-device"}); !errors.Is(err, ErrDataRetentionUsed) {
		t.Fatalf("stale preview reuse error = %v", err)
	}
	if _, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-expiry-create-001",
		[]DataRetentionClass{DataRetentionResource}, now,
		AuditEvent{RequestID: "retention-expiry-preview-audit-1", ActorSubject: "owner-a", DeviceID: "owner-device"}); err != nil {
		t.Fatal(err)
	}
	expired, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-expiry-create-002",
		[]DataRetentionClass{DataRetentionResource}, now,
		AuditEvent{RequestID: "retention-expiry-preview-audit-2", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-expired-apply-0001", expired.ID,
		expired.Confirmation, expired.ExpiresAt, AuditEvent{RequestID: "retention-expired-apply-audit-01", ActorSubject: "owner-a", DeviceID: "owner-device"}); !errors.Is(err, ErrDataRetentionExpired) {
		t.Fatalf("expired preview apply error = %v", err)
	}
}

func TestDataRetentionCutoffsAreStrictAndTerminalJobsOnly(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	cutoffNotifications, _ := dataRetentionCutoff(DataRetentionNotifications, now)
	cutoffResource, _ := dataRetentionCutoff(DataRetentionResource, now)
	cutoffJobs, _ := dataRetentionCutoff(DataRetentionWorkerJobs, now)
	for i, at := range []time.Time{cutoffNotifications, cutoffNotifications.Add(-time.Nanosecond)} {
		if _, err := db.db.ExecContext(ctx, `INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at)
			VALUES(?,?,?,?,?)`, strings.Repeat(string(rune('1'+i)), 32), "owner-a", "app-job-failed",
			strings.Repeat(string(rune('a'+i)), 32), timestamp(at)); err != nil {
			t.Fatal(err)
		}
	}
	for _, at := range []time.Time{cutoffResource, cutoffResource.Add(-time.Nanosecond)} {
		if _, err := db.db.ExecContext(ctx, `INSERT INTO resource_samples(scope,app_id,observed_at,payload_json) VALUES('system','',?,'{}')`, timestamp(at)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO homeos_workers(worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at)
		VALUES('boundary-worker','owner-a','boundary-worker-key','Worker','linux','["cpu.word-count"]','active',?)`, timestamp(now)); err != nil {
		t.Fatal(err)
	}
	for i, item := range []struct {
		state   string
		updated time.Time
	}{
		{"succeeded", cutoffJobs},
		{"failed", cutoffJobs.Add(-time.Nanosecond)},
		{"queued", cutoffJobs.Add(-time.Hour)},
	} {
		result := ""
		if item.state == "succeeded" {
			result = `{"wordCount":1}`
		}
		if _, err := db.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,result_json,created_at,updated_at)
			VALUES(?,'owner-a','boundary-worker','text.word-count','x',?,0,?,?,?)`, strings.Repeat(string(rune('d'+i)), 32),
			item.state, result, timestamp(item.updated), timestamp(item.updated)); err != nil {
			t.Fatal(err)
		}
	}
	preview, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-boundary-create-key-01",
		[]DataRetentionClass{DataRetentionNotifications, DataRetentionResource, DataRetentionWorkerJobs}, now,
		AuditEvent{RequestID: "retention-boundary-preview-audit-01", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil {
		t.Fatal(err)
	}
	for _, count := range preview.Counts {
		if count.ExpectedCount != 1 {
			t.Fatalf("strict cutoff count for %s = %d, want one", count.Class, count.ExpectedCount)
		}
	}
}

func TestDataRetentionAuditFailureRollsBackDeletionAndPreviewConsumption(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	seedDataRetentionRows(t, db, now)
	preview, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-rollback-create-01",
		[]DataRetentionClass{DataRetentionNotifications}, now,
		AuditEvent{RequestID: "retention-rollback-preview-aud-01", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_retention_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='data.retention.apply' BEGIN SELECT RAISE(ABORT,'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-rollback-apply-001", preview.ID,
		preview.Confirmation, now.Add(time.Minute), AuditEvent{RequestID: "retention-rollback-apply-aud-1", ActorSubject: "owner-a", DeviceID: "owner-device"}); err == nil {
		t.Fatal("apply succeeded despite injected audit failure")
	}
	if got := retentionRowCount(t, db, "notifications"); got != 2 {
		t.Fatalf("notification rows after audit rollback = %d, want two", got)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_retention_audit`); err != nil {
		t.Fatal(err)
	}
	if result, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-rollback-apply-002", preview.ID,
		preview.Confirmation, now.Add(2*time.Minute), AuditEvent{RequestID: "retention-rollback-apply-aud-2", ActorSubject: "owner-a", DeviceID: "owner-device"}); err != nil || result.Status != "applied" {
		t.Fatalf("apply after rollback = %#v, %v", result, err)
	}
}

func TestDataRetentionPreviewAuditFailureLeavesNoPreview(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_retention_preview_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='data.retention.preview' BEGIN SELECT RAISE(ABORT,'injected'); END`); err != nil {
		t.Fatal(err)
	}
	_, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-preview-audit-fail-01",
		[]DataRetentionClass{DataRetentionNotifications}, time.Now().UTC(),
		AuditEvent{RequestID: "retention-preview-audit-fail-001", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err == nil {
		t.Fatal("preview succeeded despite injected audit failure")
	}
	var previews, audits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM data_retention_previews`).Scan(&previews); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='data.retention.preview'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if previews != 0 || audits != 0 {
		t.Fatalf("preview/audit rows after failed transaction = %d/%d", previews, audits)
	}
}

func TestDataRetentionPreviewCapacityAndReplayGrace(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	for i := 0; i < MaxDataRetentionPreviews; i++ {
		key := "retention-capacity-create-key-" + strings.Repeat("0", 3-len(fmt.Sprint(i))) + fmt.Sprint(i)
		requestID := "retention-capacity-audit-" + strings.Repeat("0", 3-len(fmt.Sprint(i))) + fmt.Sprint(i)
		if _, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", key,
			[]DataRetentionClass{DataRetentionNotifications}, now,
			AuditEvent{RequestID: requestID, ActorSubject: "owner-a", DeviceID: "owner-device"}); err != nil {
			t.Fatalf("create preview %d: %v", i, err)
		}
	}
	if _, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-capacity-overflow-01",
		[]DataRetentionClass{DataRetentionNotifications}, now,
		AuditEvent{RequestID: "retention-capacity-overflow-aud-1", ActorSubject: "owner-a", DeviceID: "owner-device"}); !errors.Is(err, ErrDataRetentionCapacity) {
		t.Fatalf("capacity overflow error = %v", err)
	}
	later := now.Add(DataRetentionPreviewTTL + DataRetentionReplayGrace + time.Second)
	if _, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-capacity-after-grace-01",
		[]DataRetentionClass{DataRetentionNotifications}, later,
		AuditEvent{RequestID: "retention-capacity-after-grace-aud-1", ActorSubject: "owner-a", DeviceID: "owner-device"}); err != nil {
		t.Fatalf("create after replay grace: %v", err)
	}
	var retained int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM data_retention_previews WHERE owner_subject='owner-a'`).Scan(&retained); err != nil || retained != 1 {
		t.Fatalf("retained previews after replay cleanup = %d, %v", retained, err)
	}
}

func TestDataRetentionDeleteFailureRollsBackEarlierClassDeletion(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	seedDataRetentionRows(t, db, now)
	preview, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-delete-fault-create-1",
		[]DataRetentionClass{DataRetentionNotifications, DataRetentionResource}, now,
		AuditEvent{RequestID: "retention-delete-fault-preview-1", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_retention_resource_delete BEFORE DELETE ON resource_samples
		BEGIN SELECT RAISE(ABORT,'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-delete-fault-apply-1", preview.ID,
		preview.Confirmation, now.Add(time.Minute), AuditEvent{RequestID: "retention-delete-fault-audit-1", ActorSubject: "owner-a", DeviceID: "owner-device"}); err == nil {
		t.Fatal("apply succeeded despite injected second-class delete failure")
	}
	if got := retentionRowCount(t, db, "notifications"); got != 2 {
		t.Fatalf("notification rows after delete rollback = %d, want two", got)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_retention_resource_delete`); err != nil {
		t.Fatal(err)
	}
	if result, err := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-delete-fault-apply-2", preview.ID,
		preview.Confirmation, now.Add(2*time.Minute), AuditEvent{RequestID: "retention-delete-fault-audit-2", ActorSubject: "owner-a", DeviceID: "owner-device"}); err != nil || result.Status != "applied" {
		t.Fatalf("apply after deletion rollback = %#v, %v", result, err)
	}
}

func TestDataRetentionConcurrentApplyCommitsAtMostOnce(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	seedDataRetentionRows(t, db, now)
	preview, err := db.CreateDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-race-create-request-01",
		[]DataRetentionClass{DataRetentionNotifications}, now,
		AuditEvent{RequestID: "retention-race-preview-audit-01", ActorSubject: "owner-a", DeviceID: "owner-device"})
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var ready sync.WaitGroup
	ready.Add(2)
	for i := 0; i < 2; i++ {
		go func(index int) {
			ready.Done()
			<-start
			_, applyErr := db.ApplyDataRetentionPreview(ctx, "owner-a", "owner-device", "retention-race-apply-request-000"+string(rune('1'+index)),
				preview.ID, preview.Confirmation, now.Add(time.Minute), AuditEvent{RequestID: "retention-race-audit-request-000" + string(rune('1'+index)),
					ActorSubject: "owner-a", DeviceID: "owner-device"})
			results <- applyErr
		}(i)
	}
	ready.Wait()
	close(start)
	first, second := <-results, <-results
	successes := 0
	for _, result := range []error{first, second} {
		if result == nil {
			successes++
		}
	}
	if successes != 1 || retentionRowCount(t, db, "notifications") != 1 {
		t.Fatalf("concurrent apply errors = %v, %v; successes=%d remaining notifications=%d", first, second, successes, retentionRowCount(t, db, "notifications"))
	}
	var successAudits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='data.retention.apply' AND result='success'`).Scan(&successAudits); err != nil || successAudits != 1 {
		t.Fatalf("successful apply audits = %d, %v", successAudits, err)
	}
}

func TestDataRetentionSchema33UpgradePreservesSchema32Rows(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutUser(ctx, User{Subject: "owner-a", DisplayName: "Owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at)
		VALUES(?,?,?,?,?)`, strings.Repeat("c", 32), "owner-a", "app-job-failed", strings.Repeat("d", 32), timestamp(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO resource_samples(scope,app_id,observed_at,payload_json) VALUES('system','',?,'{}')`, timestamp(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO homeos_workers(worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at)
		VALUES('migration-worker','owner-a','migration-worker-key','Worker','linux','["cpu.word-count"]','active',?)`, timestamp(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,created_at,updated_at)
		VALUES(?, 'owner-a','migration-worker','text.word-count','kept','queued',?,?)`, strings.Repeat("e", 32), timestamp(time.Now().UTC()), timestamp(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordAudit(ctx, AuditEvent{RequestID: "retention-migration-audit-0001", ActorSubject: "owner-a",
		Action: "test.preserved", Target: "schema32", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TABLE data_retention_previews;
		DELETE FROM schema_migrations WHERE version>32;
		INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(32,'2026-11-27T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upgraded.Close() })
	for _, item := range []struct{ table string }{{"notifications"}, {"resource_samples"}, {"worker_jobs"}, {"audit_events"}} {
		if count := retentionRowCount(t, upgraded, item.table); count != 1 {
			t.Fatalf("%s rows after schema upgrade = %d, want one", item.table, count)
		}
	}
	var version int
	if err := upgraded.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version = %d, %v", version, err)
	}
	var tableCount int
	if err := upgraded.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='data_retention_previews'`).Scan(&tableCount); err != nil || tableCount != 1 {
		t.Fatalf("preview table count = %d, %v", tableCount, err)
	}
	for _, name := range []string{"notifications_owner_idx", "resource_samples_window_idx", "worker_jobs_owner_idx", "audit_events_created_idx"} {
		var indexCount int
		if err := upgraded.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&indexCount); err != nil || indexCount != 1 {
			t.Fatalf("schema-32 index %q count = %d, %v", name, indexCount, err)
		}
	}
}

func seedDataRetentionRows(t *testing.T, db *Store, now time.Time) {
	t.Helper()
	ctx := context.Background()
	for i, at := range []time.Time{now.Add(-100 * 24 * time.Hour), now.Add(-time.Hour)} {
		id := strings.Repeat(string(rune('1'+i)), 32)
		source := strings.Repeat(string(rune('a'+i)), 32)
		if _, err := db.db.ExecContext(ctx, `INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at)
			VALUES(?,?,?,?,?)`, id, "owner-a", "app-job-failed", source, timestamp(at)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.db.ExecContext(ctx, `INSERT INTO resource_samples(scope,app_id,observed_at,payload_json) VALUES('system','',?,'{}')`, timestamp(at)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.db.ExecContext(ctx, `INSERT INTO homeos_workers(worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at)
		VALUES('retention-worker','owner-a','retention-worker-key','Worker','linux','["cpu.word-count"]','active',?)`, timestamp(now)); err != nil {
		t.Fatal(err)
	}
	for _, job := range []struct {
		id, state, updated, result string
	}{
		{strings.Repeat("e", 32), "succeeded", timestamp(now.Add(-40 * 24 * time.Hour)), `{"wordCount":1}`},
		{strings.Repeat("f", 32), "queued", timestamp(now.Add(-40 * 24 * time.Hour)), ""},
	} {
		if _, err := db.db.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,result_json,created_at,updated_at)
			VALUES(?,'owner-a','retention-worker','text.word-count','input',?,0,?,?,?)`, job.id, job.state, job.result, timestamp(now.Add(-40*24*time.Hour)), job.updated); err != nil {
			t.Fatal(err)
		}
	}
}

func retentionRowCount(t *testing.T, db *Store, fixedFrom string) int {
	t.Helper()
	query := "SELECT COUNT(*) FROM " + fixedFrom
	var count int
	if err := db.db.QueryRowContext(context.Background(), query).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}
