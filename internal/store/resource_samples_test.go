package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResourceSampleMigrationAndQueryPagination(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "schema-10.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.ExecContext(ctx, `CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
		INSERT INTO schema_migrations(version,applied_at) VALUES(10,'2026-11-01T00:00:00Z');`); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version int
	if err := db.db.QueryRowContext(ctx, "SELECT MAX(version) FROM schema_migrations").Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migrated schema version = %d, err=%v", version, err)
	}
	base := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	for index := 0; index < 5; index++ {
		if err := db.RecordResourceSample(ctx, ResourceSample{Scope: "system", ObservedAt: base.Add(time.Duration(index) * time.Minute), Payload: json.RawMessage(`{"memoryAvailableBytes":1024}`)}); err != nil {
			t.Fatalf("record sample %d: %v", index, err)
		}
	}
	// Replaying the same poll timestamp is safe and does not create another row.
	if err := db.RecordResourceSample(ctx, ResourceSample{Scope: "system", ObservedAt: base.Add(time.Minute), Payload: json.RawMessage(`{"memoryAvailableBytes":2048}`)}); err != nil {
		t.Fatalf("record duplicate poll: %v", err)
	}
	page, hasMore, err := db.ListResourceSamples(ctx, "system", "", base, base.Add(10*time.Minute), nil, 2)
	if err != nil || !hasMore || len(page) != 2 || !page[0].ObservedAt.Equal(base.Add(3*time.Minute)) || !page[1].ObservedAt.Equal(base.Add(4*time.Minute)) {
		t.Fatalf("newest resource page = %#v, hasMore=%v, err=%v", page, hasMore, err)
	}
	cursor := page[0].ObservedAt
	previous, hasMore, err := db.ListResourceSamples(ctx, "system", "", base, base.Add(10*time.Minute), &cursor, 2)
	if err != nil || !hasMore || len(previous) != 2 || !previous[0].ObservedAt.Equal(base.Add(time.Minute)) || !previous[1].ObservedAt.Equal(base.Add(2*time.Minute)) {
		t.Fatalf("previous resource page = %#v, hasMore=%v, err=%v", previous, hasMore, err)
	}
	last, hasMore, err := db.ListResourceSamples(ctx, "system", "", base, base.Add(10*time.Minute), &previous[0].ObservedAt, 2)
	if err != nil || hasMore || len(last) != 1 || !last[0].ObservedAt.Equal(base) {
		t.Fatalf("last resource page = %#v, hasMore=%v, err=%v", last, hasMore, err)
	}
	fractionalStart := base.Add(10 * time.Minute)
	for _, offset := range []time.Duration{250 * time.Millisecond, 750 * time.Millisecond} {
		if err := db.RecordResourceSample(ctx, ResourceSample{Scope: "system", ObservedAt: fractionalStart.Add(offset), Payload: json.RawMessage(`{"fraction":true}`)}); err != nil {
			t.Fatal(err)
		}
	}
	fractional, hasMore, err := db.ListResourceSamples(ctx, "system", "", fractionalStart, fractionalStart.Add(time.Second), nil, 1)
	if err != nil || !hasMore || len(fractional) != 1 || !fractional[0].ObservedAt.Equal(fractionalStart.Add(750*time.Millisecond)) {
		t.Fatalf("fractional-second page = %#v, hasMore=%v, err=%v", fractional, hasMore, err)
	}
	fractionalCursor := fractional[0].ObservedAt
	olderFractional, hasMore, err := db.ListResourceSamples(ctx, "system", "", fractionalStart, fractionalStart.Add(time.Second), &fractionalCursor, 1)
	if err != nil || hasMore || len(olderFractional) != 1 || !olderFractional[0].ObservedAt.Equal(fractionalStart.Add(250*time.Millisecond)) {
		t.Fatalf("fractional-second cursor page = %#v, hasMore=%v, err=%v", olderFractional, hasMore, err)
	}
}

func TestResourceSampleMigrationNormalizesVariablePrecisionTimes(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "schema-eleven.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.ExecContext(ctx, `CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
		INSERT INTO schema_migrations(version,applied_at) VALUES(11,'2026-11-15T00:00:00Z');
		CREATE TABLE resource_samples(sample_id INTEGER PRIMARY KEY AUTOINCREMENT,scope TEXT NOT NULL,app_id TEXT NOT NULL DEFAULT '',observed_at TEXT NOT NULL,payload_json TEXT NOT NULL,UNIQUE(scope,app_id,observed_at));
		INSERT INTO resource_samples(scope,app_id,observed_at,payload_json) VALUES
		('system','','2026-11-15T12:00:00Z','{}'),
		('system','','2026-11-15T12:00:00.25Z','{}');`)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var timestamps []string
	rows, err := db.db.QueryContext(ctx, "SELECT observed_at FROM resource_samples ORDER BY observed_at")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		timestamps = append(timestamps, value)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	want := []string{"2026-11-15T12:00:00.000000000Z", "2026-11-15T12:00:00.250000000Z"}
	if len(timestamps) != len(want) || timestamps[0] != want[0] || timestamps[1] != want[1] {
		t.Fatalf("normalized resource timestamps = %#v, want %#v", timestamps, want)
	}
}

func TestResourceSampleValidationAndRetention(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	invalid := []ResourceSample{
		{Scope: "unknown", ObservedAt: now, Payload: json.RawMessage(`{}`)},
		{Scope: "system", AppID: "demo", ObservedAt: now, Payload: json.RawMessage(`{}`)},
		{Scope: "app", AppID: "Upper", ObservedAt: now, Payload: json.RawMessage(`{}`)},
		{Scope: "app", AppID: "demo", ObservedAt: now, Payload: json.RawMessage(`[]`)},
		{Scope: "system", ObservedAt: now, Payload: json.RawMessage(`{"x":"` + strings.Repeat("x", ResourceSampleMaxPayloadBytes) + `"}`)},
	}
	for _, sample := range invalid {
		if err := db.RecordResourceSample(ctx, sample); err == nil {
			t.Errorf("RecordResourceSample accepted invalid sample %#v", sample)
		}
	}
	old := now.Add(-ResourceSampleRetention - time.Second)
	if err := db.RecordResourceSample(ctx, ResourceSample{Scope: "system", ObservedAt: old, Payload: json.RawMessage(`{"old":true}`)}); err != nil {
		t.Fatal(err)
	}
	if err := db.PruneResourceSamples(ctx, now.Add(-ResourceSampleRetention)); err != nil {
		t.Fatalf("prune stale samples without a new poll: %v", err)
	}
	var count int
	if err := db.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM resource_samples").Scan(&count); err != nil || count != 0 {
		t.Fatalf("pruned row count = %d, err=%v; want 0", count, err)
	}
	if err := db.RecordResourceSample(ctx, ResourceSample{Scope: "system", ObservedAt: now, Payload: json.RawMessage(`{"current":true}`)}); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM resource_samples").Scan(&count); err != nil || count != 1 {
		t.Fatalf("retention row count = %d, err=%v; want 1", count, err)
	}
	if _, _, err := db.ListResourceSamples(ctx, "app", "other-app", now.Add(-time.Hour), now.Add(time.Hour), nil, 1); err != nil {
		t.Fatalf("empty app-scoped history query: %v", err)
	}
	if _, _, err := db.ListResourceSamples(ctx, "system", "demo", now.Add(-time.Hour), now, nil, 1); err == nil {
		t.Fatal("system history query accepted an app ID")
	}
}

func TestResourceSampleGlobalRowCap(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	base := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := tx.PrepareContext(ctx, "INSERT INTO resource_samples(scope,app_id,observed_at,payload_json) VALUES('system','',?, '{}')")
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < ResourceSampleMaxRows; index++ {
		if _, err := statement.ExecContext(ctx, resourceTimestamp(base.Add(time.Duration(index)*time.Second))); err != nil {
			statement.Close()
			t.Fatal(err)
		}
	}
	if err := statement.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	latest := base.Add(time.Duration(ResourceSampleMaxRows) * time.Second)
	if err := db.RecordResourceSample(ctx, ResourceSample{Scope: "system", ObservedAt: latest, Payload: json.RawMessage(`{"latest":true}`)}); err != nil {
		t.Fatalf("record sample that triggers cap: %v", err)
	}
	var count int
	if err := db.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM resource_samples").Scan(&count); err != nil || count != ResourceSampleMaxRows {
		t.Fatalf("resource sample count = %d, err=%v; want %d", count, err, ResourceSampleMaxRows)
	}
	var earliest string
	if err := db.db.QueryRowContext(ctx, "SELECT observed_at FROM resource_samples ORDER BY observed_at LIMIT 1").Scan(&earliest); err != nil {
		t.Fatal(err)
	}
	parsed, err := parseTimestamp(earliest)
	if err != nil || !parsed.Equal(base.Add(time.Second)) {
		t.Fatalf("earliest retained sample = %s, %v; want second sample", earliest, err)
	}
}
