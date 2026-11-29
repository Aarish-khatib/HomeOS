package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"homeos/internal/atlas/evidence"
)

func TestUSGSObservationSnapshotUpsertFailureAndRetention(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	current := testEarthquakeObservation("current", now, now.Add(-time.Hour))
	expired := testEarthquakeObservation("expired", now, now.Add(-USGSObservationRetention-time.Hour))
	if err := database.SaveUSGSEarthquakeSnapshot(ctx, now, now, "current", []evidence.Observation{current, expired}); err != nil {
		t.Fatal(err)
	}
	items, state, err := database.LoadUSGSEarthquakeSnapshot(ctx, 10)
	if err != nil || len(items) != 1 || items[0].ID != current.ID || state.Availability != "online" || state.RecordCount != 1 || !state.LastSuccess.Equal(now) {
		t.Fatalf("saved snapshot = %#v, %#v, %v", items, state, err)
	}
	if err := database.RecordUSGSEarthquakeFailure(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	items, state, err = database.LoadUSGSEarthquakeSnapshot(ctx, 10)
	if err != nil || len(items) != 1 || state.Availability != "offline" || !state.LastSuccess.Equal(now) || !state.LastChecked.Equal(now.Add(time.Minute)) {
		t.Fatalf("failed refresh did not preserve cache: %#v, %#v, %v", items, state, err)
	}
	if err := database.SaveUSGSEarthquakeSnapshot(ctx, now.Add(2*time.Minute), now.Add(time.Minute), "current", []evidence.Observation{current, current}); err == nil {
		t.Fatal("duplicate observation IDs accepted")
	}
	if _, _, err := database.LoadUSGSEarthquakeSnapshot(ctx, MaxUSGSObservationBatch+1); err == nil {
		t.Fatal("oversized read limit accepted")
	}
}

func TestUSGSSnapshotIsAtomicWhenDatabaseRejectsARecord(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.db.Exec(`CREATE TRIGGER reject_test_event BEFORE INSERT ON atlas_observations
		WHEN NEW.observation_id='usgs:earthquake:reject' BEGIN SELECT RAISE(ABORT,'injected failure'); END`); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	err = database.SaveUSGSEarthquakeSnapshot(ctx, now, now, "current", []evidence.Observation{
		testEarthquakeObservation("accepted-first", now, now.Add(-time.Minute)),
		testEarthquakeObservation("reject", now, now.Add(-time.Second)),
	})
	if err == nil {
		t.Fatal("injected database failure did not abort snapshot")
	}
	items, state, err := database.LoadUSGSEarthquakeSnapshot(ctx, 10)
	if err != nil || len(items) != 0 || !state.LastSuccess.IsZero() {
		t.Fatalf("partial snapshot was committed: %#v, %#v, %v", items, state, err)
	}
}

func TestSchemaSixDatabaseMigratesToCurrentAtlasSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schema-six.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
		INSERT INTO schema_migrations(version,applied_at) VALUES(6,'2026-11-14T00:00:00Z');`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var version int
	if err := store.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migrated schema version = %d, %v", version, err)
	}
	if _, err := store.db.Exec(`INSERT INTO atlas_usgs_state(source_id,last_checked_at,availability,record_count) VALUES('invalid','now','online',0)`); err == nil {
		t.Fatal("USGS source-state identity constraint is missing")
	}
}

func testEarthquakeObservation(id string, retrievedAt, observedAt time.Time) evidence.Observation {
	sourceID := "usgs:" + id
	return evidence.Observation{
		SchemaVersion: evidence.SchemaVersion, ID: "usgs:earthquake:" + id,
		Subject: evidence.Subject{Kind: "natural-hazard", ID: sourceID},
		Claim:   "M 2.5 - Test earthquake", Source: evidence.Source{
			ID: USGSEarthquakeSourceID, Name: "USGS Earthquake Hazards Program",
			URL:            "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson",
			AttributionURL: "https://www.usgs.gov/information-policies-and-instructions/acknowledging-or-crediting-usgs",
			TermsURL:       "https://www.usgs.gov/information-policies-and-instructions/copyrights-and-credits",
			License:        "USGS public-domain information; verify third-party material",
		},
		ObservedFrom: observedAt, ObservedTo: observedAt, RetrievedAt: retrievedAt,
		Location:    &evidence.Location{Latitude: 37.7, Longitude: -122.4},
		Confidence:  evidence.Confidence{Score: 1, Basis: "source-reported"},
		Uncertainty: evidence.Uncertainty{Note: "The summary feed does not provide numeric accuracy."},
		Status:      evidence.Status{Availability: "online", Freshness: "current", CheckedAt: retrievedAt},
		Provenance: evidence.Provenance{Steps: []evidence.ProvenanceStep{{Operation: "source-record"},
			{Operation: "normalized", InputEvidenceIDs: []string{sourceID}}}},
	}
}
