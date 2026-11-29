package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"homeos/internal/atlas/adsblol"
	"homeos/internal/atlas/evidence"
)

func TestADSBLolSnapshotReplacesLatestAndFailurePreservesIt(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, time.November, 15, 12, 0, 0, 0, time.UTC)
	first := testAircraftObservation("abc123", now, now.Add(-10*time.Second))
	second := testAircraftObservation("def456", now, now.Add(-20*time.Second))
	if err := database.SaveADSBLolAircraftSnapshot(ctx, now, now, []evidence.Observation{first, second}); err != nil {
		t.Fatal(err)
	}
	items, state, err := database.LoadADSBLolAircraftSnapshot(ctx)
	if err != nil || len(items) != 2 || state.SourceID != adsblol.SourceID || state.RecordCount != 2 || state.Availability != "online" || !state.LastSuccessAt.Equal(now) {
		t.Fatalf("initial aircraft cache = %#v %#v %v", items, state, err)
	}
	next := now.Add(5 * time.Minute)
	third := testAircraftObservation("789abc", next, next.Add(-5*time.Second))
	if err := database.SaveADSBLolAircraftSnapshot(ctx, next, next, []evidence.Observation{third}); err != nil {
		t.Fatal(err)
	}
	items, state, err = database.LoadADSBLolAircraftSnapshot(ctx)
	if err != nil || len(items) != 1 || items[0].ID != third.ID || state.RecordCount != 1 {
		t.Fatalf("replacement cache = %#v %#v %v", items, state, err)
	}
	retryAt := next.Add(time.Hour)
	if err := database.RecordADSBLolAircraftFailure(ctx, next.Add(time.Minute), retryAt); err != nil {
		t.Fatal(err)
	}
	items, state, err = database.LoadADSBLolAircraftSnapshot(ctx)
	if err != nil || len(items) != 1 || state.Availability != "offline" || state.LastSuccessAt != next || state.RetryAfterAt == nil || !state.RetryAfterAt.Equal(retryAt) {
		t.Fatalf("failed refresh lost prior snapshot/state: %#v %#v %v", items, state, err)
	}
}

func TestADSBLolSnapshotRejectsInvalidAndDuplicateRecords(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, time.November, 15, 12, 0, 0, 0, time.UTC)
	valid := testAircraftObservation("abc123", now, now.Add(-time.Second))
	for _, records := range [][]evidence.Observation{{valid, valid}, {testEarthquakeObservation("wrong-source", now, now.Add(-time.Second))}} {
		if err := database.SaveADSBLolAircraftSnapshot(ctx, now, now, records); err == nil {
			t.Fatal("invalid aircraft snapshot accepted")
		}
	}
	if _, state, err := database.LoadADSBLolAircraftSnapshot(ctx); err != nil || !state.LastSuccessAt.IsZero() {
		t.Fatalf("rejected snapshot changed stored state: %#v %v", state, err)
	}
}

func TestAtlasAircraftSchemaMigratesFromVersionEight(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "schema-eight.db")
	database, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`UPDATE schema_migrations SET version=8`); err != nil {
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

func testAircraftObservation(address string, retrievedAt, observedAt time.Time) evidence.Observation {
	return evidence.Observation{
		SchemaVersion: evidence.SchemaVersion, ID: "adsblol:aircraft:" + address,
		Subject: evidence.Subject{Kind: "aircraft", ID: "icao:" + address}, Claim: "ADSB.lol reports a current aircraft position.",
		Source: evidence.Source{ID: adsblol.SourceID, Name: "ADSB.lol", URL: "https://api.adsb.lol/docs", AttributionURL: adsblol.AttributionURL,
			License: "Open Database License (ODbL) 1.0", TermsURL: adsblol.TermsURL},
		ObservedFrom: observedAt, ObservedTo: observedAt, RetrievedAt: retrievedAt,
		Location:    &evidence.Location{Latitude: 12.9, Longitude: 77.5},
		Confidence:  evidence.Confidence{Score: 0.75, Basis: "source-reported"},
		Uncertainty: evidence.Uncertainty{Note: "Position age and error bounds are not separately known."},
		Status:      evidence.Status{Availability: "online", Freshness: "current", CheckedAt: retrievedAt},
		Provenance:  evidence.Provenance{Steps: []evidence.ProvenanceStep{{Operation: "source-record"}, {Operation: "normalized"}}},
	}
}
