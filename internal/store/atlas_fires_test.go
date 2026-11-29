package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/atlas/firms"
)

func TestFIRMSFireSnapshotReplacesLatestAndFailurePreservesIt(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	firstAt := time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)
	first := testFIRMSObservation(t, firstAt, "12.5,77.25")
	if err := database.SaveFIRMSFireSnapshot(ctx, firstAt, []evidence.Observation{first}); err != nil {
		t.Fatal(err)
	}
	items, state, err := database.LoadFIRMSFireSnapshot(ctx)
	if err != nil || len(items) != 1 || state.SourceID != firms.SourceID || state.RecordCount != 1 || state.Availability != "online" || !state.LastSuccessAt.Equal(firstAt) {
		t.Fatalf("initial FIRMS fire cache = %#v %#v %v", items, state, err)
	}
	if items[0].Source.ProductID != firms.SourceDataset || items[0].Source.RequiredCitation != firms.RequiredCitation ||
		items[0].Source.RequiredDisclaimer != firms.RequiredDisclaimer || items[0].Source.DisclaimerURL != firms.DisclaimerURL {
		t.Fatalf("FIRMS attribution metadata did not survive the database round trip: %#v", items[0].Source)
	}
	secondAt := firstAt.Add(15 * time.Minute)
	second := testFIRMSObservation(t, secondAt, "13.5,78.25")
	if err := database.SaveFIRMSFireSnapshot(ctx, secondAt, []evidence.Observation{second}); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordFIRMSFireFailure(ctx, secondAt.Add(time.Minute), secondAt.Add(45*time.Minute)); err != nil {
		t.Fatal(err)
	}
	items, state, err = database.LoadFIRMSFireSnapshot(ctx)
	if err != nil || len(items) != 1 || items[0].ID != second.ID || state.Availability != "offline" || !state.LastSuccessAt.Equal(secondAt) || state.RetryAfterAt == nil || !state.RetryAfterAt.Equal(secondAt.Add(45*time.Minute)) {
		t.Fatalf("failed refresh lost previous FIRMS data/state: %#v %#v %v", items, state, err)
	}
}

func TestFIRMSFireSnapshotRejectsInvalidDuplicateAndOversizedRecords(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)
	valid := testFIRMSObservation(t, now, "12.5,77.25")
	wrong := valid
	wrong.Source.ID = "other-feed"
	if err := database.SaveFIRMSFireSnapshot(ctx, now, []evidence.Observation{valid, valid}); err == nil {
		t.Fatal("duplicate FIRMS record accepted")
	}
	if err := database.SaveFIRMSFireSnapshot(ctx, now, []evidence.Observation{wrong}); err == nil {
		t.Fatal("foreign source record accepted")
	}
	tooMany := make([]evidence.Observation, MaxStoredFIRMSFireObservations+1)
	for index := range tooMany {
		tooMany[index] = valid
		tooMany[index].ID = "firms:fire:" + strings.Repeat("a", 31) + string(rune('a'+index%26))
		tooMany[index].Subject.ID = tooMany[index].ID
	}
	if err := database.SaveFIRMSFireSnapshot(ctx, now, tooMany); err == nil {
		t.Fatal("oversized FIRMS record set accepted")
	}
	if items, state, err := database.LoadFIRMSFireSnapshot(ctx); err != nil || len(items) != 0 || !state.LastSuccessAt.IsZero() {
		t.Fatalf("rejected FIRMS snapshot changed cache: %#v %#v %v", items, state, err)
	}
}

func TestFIRMSFireSnapshotWriteIsAtomic(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)
	old := testFIRMSObservation(t, now, "12.5,77.25")
	if err := database.SaveFIRMSFireSnapshot(ctx, now, []evidence.Observation{old}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`CREATE TRIGGER reject_firms_test BEFORE INSERT ON atlas_firms_fire_observations BEGIN SELECT RAISE(ABORT,'injected failure'); END`); err != nil {
		t.Fatal(err)
	}
	newer := testFIRMSObservation(t, now.Add(time.Minute), "13.5,78.25")
	if err := database.SaveFIRMSFireSnapshot(ctx, now.Add(time.Minute), []evidence.Observation{newer}); err == nil {
		t.Fatal("injected FIRMS snapshot failure was not returned")
	}
	items, state, err := database.LoadFIRMSFireSnapshot(ctx)
	if err != nil || len(items) != 1 || items[0].ID != old.ID || !state.LastSuccessAt.Equal(now) {
		t.Fatalf("failed FIRMS transaction replaced snapshot: %#v %#v %v", items, state, err)
	}
}

func TestAtlasFIRMSFireSchemaMigratesFromVersionNine(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "schema-nine.db")
	database, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`UPDATE schema_migrations SET version=9`); err != nil {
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
	var version int
	if err := database.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema version = %d, %v", version, err)
	}
}

func testFIRMSObservation(t *testing.T, retrievedAt time.Time, coordinates string) evidence.Observation {
	t.Helper()
	parts := strings.Split(coordinates, ",")
	data := "latitude,longitude,bright_ti4,scan,track,acq_date,acq_time,satellite,instrument,confidence,version,bright_ti5,frp,daynight\n" +
		parts[0] + "," + parts[1] + ",340.1,0.4,0.5," + retrievedAt.Format("2006-01-02") + "," + retrievedAt.Format("1504") + ",N20,VIIRS,h,2.0NRT,290.2,3.4,D\n"
	snapshot, err := firms.ParseSnapshot([]byte(data), retrievedAt)
	if err != nil || len(snapshot.Observations) != 1 {
		t.Fatalf("parse FIRMS test observation = %#v, %v", snapshot, err)
	}
	return snapshot.Observations[0]
}
