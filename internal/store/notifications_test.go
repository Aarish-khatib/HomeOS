package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openNotificationTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, subject := range []string{"owner-a", "owner-b"} {
		if err := db.PutUser(context.Background(), User{Subject: subject, DisplayName: subject}); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func createNotificationForTest(t *testing.T, db *Store, subject, eventType, sourceID string, createdAt time.Time) {
	t.Helper()
	tx, err := db.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := insertFailureNotificationTx(context.Background(), tx, subject, eventType, sourceID, createdAt); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestNotificationListAndReadAreAccountScopedAndIdempotent(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	sourceID := "0123456789abcdef0123456789abcdef"
	createNotificationForTest(t, db, "owner-a", "app-job-failed", sourceID, now)
	createNotificationForTest(t, db, "owner-a", "app-job-failed", sourceID, now.Add(time.Minute))

	items, err := db.ListNotifications(ctx, "owner-a", "", 100)
	if err != nil || len(items) != 1 || items[0].Type != "app-job-failed" || items[0].SourceID != sourceID || items[0].UserSubject != "owner-a" {
		t.Fatalf("owner notification list = %#v, %v", items, err)
	}
	other, err := db.ListNotifications(ctx, "owner-b", "", 100)
	if err != nil || len(other) != 0 {
		t.Fatalf("other account notification list = %#v, %v", other, err)
	}
	if err := db.MarkNotificationRead(ctx, "owner-b", items[0].ID, now); err != sql.ErrNoRows {
		t.Fatalf("cross-account read error = %v, want sql.ErrNoRows", err)
	}
	if err := db.MarkNotificationRead(ctx, "owner-a", items[0].ID, now); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkNotificationRead(ctx, "owner-a", items[0].ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	items, err = db.ListNotifications(ctx, "owner-a", "", 100)
	if err != nil || len(items) != 1 || items[0].ReadAt == nil || !items[0].ReadAt.Equal(now) {
		t.Fatalf("read notification after idempotent update = %#v, %v", items, err)
	}
}

func TestNotificationSchemaUpgradesV28WithoutTouchingExistingRows(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	if _, err := db.db.ExecContext(ctx, `INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at)
		VALUES('0123456789abcdef0123456789abcdef','owner-a','app-job-failed','abcdef0123456789abcdef0123456789',?)`, timestamp(time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP INDEX notifications_owner_idx; DROP TABLE notifications;
		DELETE FROM schema_migrations; INSERT INTO schema_migrations(version,applied_at) VALUES(28,?)`, timestamp(time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var version int
	if err := db.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migrated schema version = %d, %v", version, err)
	}
	items, err := db.ListNotifications(ctx, "owner-a", "", 100)
	if err != nil || len(items) != 0 {
		t.Fatalf("schema upgrade changed rows unexpectedly: %#v, %v", items, err)
	}
}

func TestNotificationSchema31PreservesRowsAndAddsMinecraftEvents(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	defer db.Close()
	now := time.Date(2026, 11, 19, 14, 0, 0, 0, time.UTC)
	if _, err := db.db.ExecContext(ctx, `DROP INDEX IF EXISTS notifications_owner_idx; DROP TABLE notifications;
		CREATE TABLE notifications (
			notification_id TEXT PRIMARY KEY CHECK (length(notification_id)=32 AND notification_id NOT GLOB '*[^0-9a-f]*'),
			user_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			event_type TEXT NOT NULL CHECK (event_type IN ('app-job-failed','worker-job-failed')),
			source_id TEXT NOT NULL CHECK (length(source_id)=32 AND source_id NOT GLOB '*[^0-9a-f]*'),
			created_at TEXT NOT NULL, read_at TEXT NOT NULL DEFAULT '',
			UNIQUE(user_subject,event_type,source_id));
		CREATE INDEX notifications_owner_idx ON notifications(user_subject,created_at DESC,notification_id DESC);
		INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at,read_at) VALUES
			('0123456789abcdef0123456789abcdef','owner-a','app-job-failed','abcdef0123456789abcdef0123456789',?,?),
			('1123456789abcdef0123456789abcdef','owner-a','worker-job-failed','bcdef0123456789abcdef0123456789a',?,'');
		DELETE FROM schema_migrations;
		INSERT INTO schema_migrations(version,applied_at) VALUES(30,?)`, timestamp(now), timestamp(now.Add(time.Minute)),
		timestamp(now.Add(2*time.Minute)), timestamp(now)); err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	items, err := db.ListNotifications(ctx, "owner-a", "", 100)
	if err != nil || len(items) != 2 || items[0].Type != "worker-job-failed" || items[1].Type != "app-job-failed" ||
		items[1].ReadAt == nil || !items[1].ReadAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("schema 31 migration changed notification history: %#v, %v", items, err)
	}
	createNotificationForTest(t, db, "owner-a", "minecraft-client-job-failed", strings.Repeat("c", 32), now.Add(3*time.Minute))
	createNotificationForTest(t, db, "owner-a", "minecraft-client-job-reconciliation", strings.Repeat("d", 32), now.Add(4*time.Minute))
	items, err = db.ListNotifications(ctx, "owner-a", "", 100)
	if err != nil || len(items) != 4 || items[0].Type != "minecraft-client-job-reconciliation" || items[1].Type != "minecraft-client-job-failed" {
		t.Fatalf("new Minecraft notification events = %#v, %v", items, err)
	}
}

func TestNotificationSchema32PreservesRowsAndAddsCatalogPlanEvent(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	now := time.Date(2026, 11, 19, 15, 0, 0, 0, time.UTC)
	if _, err := db.db.ExecContext(ctx, `DROP INDEX IF EXISTS notifications_owner_idx; DROP TABLE notifications;
		CREATE TABLE notifications (
			notification_id TEXT PRIMARY KEY CHECK (length(notification_id)=32 AND notification_id NOT GLOB '*[^0-9a-f]*'),
			user_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			event_type TEXT NOT NULL CHECK (event_type IN ('app-job-failed','worker-job-failed','minecraft-client-job-failed','minecraft-client-job-reconciliation')),
			source_id TEXT NOT NULL CHECK (length(source_id)=32 AND source_id NOT GLOB '*[^0-9a-f]*'),
			created_at TEXT NOT NULL, read_at TEXT NOT NULL DEFAULT '',
			UNIQUE(user_subject,event_type,source_id));
		CREATE INDEX notifications_owner_idx ON notifications(user_subject,created_at DESC,notification_id DESC);
		INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at,read_at)
			VALUES('0123456789abcdef0123456789abcdef','owner-a','minecraft-client-job-failed','abcdef0123456789abcdef0123456789',?,?);
		DELETE FROM schema_migrations;
		INSERT INTO schema_migrations(version,applied_at) VALUES(31,?)`, timestamp(now), timestamp(now.Add(time.Minute)), timestamp(now)); err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	items, err := db.ListNotifications(ctx, "owner-a", "", 100)
	if err != nil || len(items) != 1 || items[0].Type != "minecraft-client-job-failed" || items[0].ReadAt == nil || !items[0].ReadAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("schema 32 migration changed existing notification: %#v, %v", items, err)
	}
	createNotificationForTest(t, db, "owner-a", "catalog-install-plan-attention", strings.Repeat("c", 32), now.Add(2*time.Minute))
	items, err = db.ListNotifications(ctx, "owner-a", "", 100)
	if err != nil || len(items) != 2 || items[0].Type != "catalog-install-plan-attention" {
		t.Fatalf("schema 32 catalog event insert/list = %#v, %v", items, err)
	}
}

func TestNotificationRetentionAndPerAccountCap(t *testing.T) {
	db := openNotificationTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	createNotificationForTest(t, db, "owner-a", "app-job-failed", fmt.Sprintf("%032x", 0), now.Add(-notificationRetention-time.Second))
	for i := 1; i <= MaxNotificationsPerUser+1; i++ {
		createNotificationForTest(t, db, "owner-a", "worker-job-failed", fmt.Sprintf("%032x", i), now.Add(time.Duration(i)*time.Second))
	}
	var count int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notifications WHERE user_subject='owner-a'`).Scan(&count); err != nil || count != MaxNotificationsPerUser {
		t.Fatalf("retained notifications = %d, %v", count, err)
	}
	var expired int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notifications WHERE user_subject='owner-a' AND source_id=?`, fmt.Sprintf("%032x", 0)).Scan(&expired); err != nil || expired != 0 {
		t.Fatalf("expired notification count = %d, %v", expired, err)
	}
	items, err := db.ListNotifications(ctx, "owner-a", "", MaxNotificationPageSize)
	if err != nil || len(items) != MaxNotificationPageSize || items[0].SourceID != fmt.Sprintf("%032x", MaxNotificationsPerUser+1) || items[len(items)-1].SourceID != fmt.Sprintf("%032x", MaxNotificationsPerUser-MaxNotificationPageSize+2) {
		t.Fatalf("bounded newest-first page = %#v, %v", items, err)
	}
	older, err := db.ListNotifications(ctx, "owner-a", items[len(items)-1].ID, MaxNotificationPageSize)
	if err != nil || len(older) != MaxNotificationPageSize || older[0].CreatedAt.After(items[len(items)-1].CreatedAt) || older[0].ID == items[len(items)-1].ID {
		t.Fatalf("stable cursor page = %#v, %v", older, err)
	}
}

func TestFailedLifecycleTransitionCreatesPrivateNotificationAtomically(t *testing.T) {
	ctx := context.Background()
	db := openNotificationTestStore(t)
	jobID := "abcdef0123456789abcdef0123456789"
	if _, err := db.db.ExecContext(ctx, `INSERT INTO lifecycle_jobs(job_id,app_id,request_key,operation,state,requested_by,created_at,updated_at)
		VALUES(?, 'memos', 'notification-test', 'install', 'queued', 'owner-a', ?, ?)`, jobID, timestamp(time.Now()), timestamp(time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, jobID, "queued", "failed", "sensitive details must not be copied"); err != nil {
		t.Fatal(err)
	}
	items, err := db.ListNotifications(ctx, "owner-a", "", 100)
	if err != nil || len(items) != 1 || items[0].Type != "app-job-failed" || items[0].SourceID != jobID {
		t.Fatalf("lifecycle notification = %#v, %v", items, err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE lifecycle_jobs SET state='queued' WHERE job_id=?`, jobID); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, jobID, "queued", "running", ""); err != nil {
		t.Fatal(err)
	}
	items, err = db.ListNotifications(ctx, "owner-a", "", 100)
	if err != nil || len(items) != 1 {
		t.Fatalf("non-failure transition changed inbox = %#v, %v", items, err)
	}
	missingUserJob := "0123456789abcdef0123456789abcdef"
	if _, err := db.db.ExecContext(ctx, `INSERT INTO lifecycle_jobs(job_id,app_id,request_key,operation,state,requested_by,created_at,updated_at)
		VALUES(?, 'memos', 'notification-missing-user', 'install', 'queued', 'missing-user', ?, ?)`, missingUserJob, timestamp(time.Now()), timestamp(time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := db.TransitionJob(ctx, missingUserJob, "queued", "failed", ""); err == nil {
		t.Fatal("failed transition with invalid notification owner succeeded")
	}
	var state string
	if err := db.db.QueryRowContext(ctx, `SELECT state FROM lifecycle_jobs WHERE job_id=?`, missingUserJob).Scan(&state); err != nil || state != "queued" {
		t.Fatalf("failed notification insertion left source state %q, %v", state, err)
	}
}
