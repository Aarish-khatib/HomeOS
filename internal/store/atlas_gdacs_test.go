package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/atlas/gdacs"
)

const gdacsTestItem = `<item><title>Test earthquake</title><description>Model estimate.</description><guid isPermaLink="false">EQ1578046</guid><link>https://www.gdacs.org/report.aspx?eventid=1578046</link><dc:subject>Earthquake</dc:subject><gdacs:fromdate>Wed, 18 Nov 2026 19:14:23 GMT</gdacs:fromdate><gdacs:todate>Wed, 18 Nov 2026 20:14:23 GMT</gdacs:todate><gdacs:iscurrent>true</gdacs:iscurrent><georss:point>-57.7514 -146.746</georss:point></item>`

func gdacsTestSnapshot(t *testing.T, retrievedAt time.Time) []evidence.Observation {
	t.Helper()
	body := []byte(`<?xml version="1.0"?><rss version="2.0" xmlns:gdacs="http://www.gdacs.org" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:georss="http://www.georss.org/georss"><channel>` + gdacsTestItem + `</channel></rss>`)
	items, err := gdacs.ParseSnapshot(body, retrievedAt)
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func TestGDACSSnapshotSaveFailurePreservesLastGoodData(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	checkedAt := time.Date(2026, time.November, 19, 0, 0, 0, 0, time.UTC)
	items := gdacsTestSnapshot(t, checkedAt)
	if len(items) != 1 || items[0].ID != "gdacs:disaster:EQ1578046" {
		t.Fatalf("unexpected normalized test observation: %+v", items)
	}
	if err := database.SaveGDACSDisasterSnapshot(ctx, checkedAt, items); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordGDACSDisasterFailure(ctx, checkedAt.Add(time.Minute), checkedAt.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, state, err := database.LoadGDACSDisasterSnapshot(ctx)
	if err != nil || len(got) != 1 || got[0].ID != items[0].ID || state.Availability != "offline" || state.RecordCount != 1 || !state.LastSuccessAt.Equal(checkedAt) {
		t.Fatalf("failure lost last good snapshot: items=%+v state=%+v err=%v", got, state, err)
	}
	invalid := items[0]
	invalid.ID = "gdacs:event:EQ1578046"
	invalid.Subject.ID = invalid.ID
	if err := database.SaveGDACSDisasterSnapshot(ctx, checkedAt.Add(2*time.Minute), []evidence.Observation{invalid}); err == nil {
		t.Fatal("noncanonical GDACS identity was accepted")
	}
}

func TestGDACSSnapshotReplacementIsAtomic(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	checkedAt := time.Date(2026, time.November, 19, 0, 0, 0, 0, time.UTC)
	items := gdacsTestSnapshot(t, checkedAt)
	if err := database.SaveGDACSDisasterSnapshot(ctx, checkedAt, items); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`CREATE TRIGGER reject_gdacs_test BEFORE INSERT ON atlas_gdacs_disaster_observations
		WHEN NEW.observation_id='gdacs:disaster:EQ1578046' BEGIN SELECT RAISE(ABORT,'injected failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := database.SaveGDACSDisasterSnapshot(ctx, checkedAt.Add(time.Minute), items); err == nil || strings.Contains(err.Error(), "injected failure") {
		t.Fatalf("expected safely wrapped insert failure, got %v", err)
	}
	got, state, err := database.LoadGDACSDisasterSnapshot(ctx)
	if err != nil || len(got) != 1 || got[0].ID != items[0].ID || !state.LastSuccessAt.Equal(checkedAt) {
		t.Fatalf("failed replace changed prior complete snapshot: items=%+v state=%+v err=%v", got, state, err)
	}
}

func TestGDACSFailureStateValidationAndEmptySnapshot(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	checkedAt := time.Date(2026, time.November, 19, 0, 0, 0, 0, time.UTC)
	if err := database.RecordGDACSDisasterFailure(ctx, checkedAt, checkedAt.Add(25*time.Hour)); err == nil {
		t.Fatal("retry time beyond the bounded interval was accepted")
	}
	if err := database.SaveGDACSDisasterSnapshot(ctx, checkedAt, []evidence.Observation{}); err != nil {
		t.Fatal(err)
	}
	got, state, err := database.LoadGDACSDisasterSnapshot(ctx)
	if err != nil || got == nil || len(got) != 0 || state.Availability != "online" || state.RecordCount != 0 {
		t.Fatalf("empty successful snapshot = %#v, %#v, %v", got, state, err)
	}
}

func TestGDACSLoadRejectsCacheIndexOrStateMismatch(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	checkedAt := time.Date(2026, time.November, 19, 0, 0, 0, 0, time.UTC)
	items := gdacsTestSnapshot(t, checkedAt)
	if err := database.SaveGDACSDisasterSnapshot(ctx, checkedAt, items); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE atlas_gdacs_disaster_observations SET observation_id='gdacs:disaster:EQ9999999'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.LoadGDACSDisasterSnapshot(ctx); err == nil {
		t.Fatal("cache row whose indexed ID differs from its evidence record was accepted")
	}
}

func TestSchema29UpgradeAddsGDACSTablesAndPreservesExistingRows(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "homeos.db")
	database, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	app, err := database.Install(ctx, testManifest(t))
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	job, _, err := database.CreateJob(ctx, Job{ID: "schema29-job", AppID: app.ID, RequestKey: "schema29-request", Operation: "start", State: "queued", RequestedBy: "schema29-owner"})
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE schema_migrations SET version=29;
		DROP TABLE atlas_gdacs_disaster_observations; DROP TABLE atlas_gdacs_disaster_state`); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	database, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if gotApp, err := database.GetApp(ctx, app.ID); err != nil || gotApp.Digest != app.Digest {
		t.Fatalf("existing app changed during schema upgrade: %#v, %v", gotApp, err)
	}
	if gotJob, err := database.GetJob(ctx, job.ID); err != nil || gotJob.State != "queued" || gotJob.RequestKey != job.RequestKey {
		t.Fatalf("existing lifecycle job changed during schema upgrade: %#v, %v", gotJob, err)
	}
	var version int
	if err := database.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema 29 upgraded to %d, %v", version, err)
	}
	var tableCount int
	if err := database.db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('atlas_gdacs_disaster_observations','atlas_gdacs_disaster_state')`).Scan(&tableCount); err != nil || tableCount != 2 {
		t.Fatalf("GDACS tables after upgrade = %d, %v", tableCount, err)
	}
}
