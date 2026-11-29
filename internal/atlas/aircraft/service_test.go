package aircraft

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"homeos/internal/atlas/adsblol"
	"homeos/internal/atlas/evidence"
	"homeos/internal/store"
)

type fakeRepository struct {
	mu    sync.Mutex
	items []evidence.Observation
	state store.AtlasAircraftSourceState
	err   error
}

func (r *fakeRepository) SaveADSBLolAircraftSnapshot(_ context.Context, checkedAt, cachedAt time.Time, records []evidence.Observation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.items = append([]evidence.Observation(nil), records...)
	r.state = store.AtlasAircraftSourceState{SourceID: adsblol.SourceID, LastCheckedAt: checkedAt, LastSuccessAt: checkedAt,
		CacheAt: &cachedAt, Availability: "online", Freshness: "current", RecordCount: len(records)}
	return nil
}

func (r *fakeRepository) RecordADSBLolAircraftFailure(_ context.Context, checkedAt, retryAfter time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.SourceID = adsblol.SourceID
	r.state.LastCheckedAt = checkedAt
	r.state.RetryAfterAt = &retryAfter
	r.state.Availability = "offline"
	return r.err
}

func (r *fakeRepository) LoadADSBLolAircraftSnapshot(context.Context) ([]evidence.Observation, store.AtlasAircraftSourceState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]evidence.Observation(nil), r.items...), r.state, r.err
}

type fakeFeed struct {
	items []evidence.Observation
	cache time.Time
	err   error
	calls int
}

func (f *fakeFeed) FetchSnapshot(context.Context, adsblol.Query) (adsblol.FeedSnapshot, error) {
	f.calls++
	return adsblol.FeedSnapshot{CachedAt: f.cache, Observations: f.items}, f.err
}

func TestServiceSnapshotIsCacheOnlyAndExplicitRefreshStoresData(t *testing.T) {
	now := time.Date(2026, time.November, 15, 12, 0, 0, 0, time.UTC)
	repository := &fakeRepository{}
	feed := &fakeFeed{cache: now, items: []evidence.Observation{aircraftObservation(now)}}
	service := newTestService(t, repository, feed, now)
	if _, err := service.Snapshot(context.Background()); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("first-run snapshot error = %v", err)
	}
	if feed.calls != 0 {
		t.Fatal("cache read contacted the feed")
	}
	if err := service.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := service.Snapshot(context.Background())
	if err != nil || len(snapshot.Items) != 1 || snapshot.Source.Availability != "online" || snapshot.Items[0].Status.Availability != "online" {
		t.Fatalf("cached snapshot = %#v, %v", snapshot, err)
	}
}

func TestServiceRateLimitPersistsRetryAndKeepsLastGoodSnapshot(t *testing.T) {
	now := time.Date(2026, time.November, 15, 12, 0, 0, 0, time.UTC)
	old := aircraftObservation(now.Add(-time.Minute))
	repository := &fakeRepository{items: []evidence.Observation{old}, state: store.AtlasAircraftSourceState{
		SourceID: adsblol.SourceID, LastCheckedAt: now.Add(-RefreshInterval), LastSuccessAt: now.Add(-time.Minute),
		Availability: "online", Freshness: "current", RecordCount: 1,
	}}
	feed := &fakeFeed{err: &adsblol.RateLimitError{RetryAfter: time.Hour}}
	service := newTestService(t, repository, feed, now)
	if err := service.Refresh(context.Background()); err == nil {
		t.Fatal("rate-limited refresh returned success")
	}
	snapshot, err := service.Snapshot(context.Background())
	if err != nil || len(snapshot.Items) != 1 || snapshot.Source.Availability != "offline" || snapshot.Source.RetryAfterAt == nil || !snapshot.Source.RetryAfterAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("rate-limited cached snapshot = %#v, %v", snapshot, err)
	}
	if snapshot.Items[0].Status.Availability != "offline" {
		t.Fatalf("cached item availability = %q", snapshot.Items[0].Status.Availability)
	}
}

func TestRunScheduleRespectsPersistedPollIntervalAndRetryAfter(t *testing.T) {
	now := time.Date(2026, time.November, 15, 12, 0, 0, 0, time.UTC)
	retry := now.Add(20 * time.Minute)
	repository := &fakeRepository{state: store.AtlasAircraftSourceState{LastCheckedAt: now.Add(-2 * time.Minute), RetryAfterAt: &retry}}
	service := newTestService(t, repository, &fakeFeed{}, now)
	delay, err := service.nextDelay(context.Background())
	if err != nil || delay != 20*time.Minute {
		t.Fatalf("next delay = %s, %v; want honor persisted retry time", delay, err)
	}
	repository.state.RetryAfterAt = nil
	delay, err = service.nextDelay(context.Background())
	if err != nil || delay != 3*time.Minute {
		t.Fatalf("next delay = %s, %v; want persisted five-minute cadence", delay, err)
	}
}

func TestStoreAircraftSnapshotAndRestartCadence(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, time.November, 15, 12, 0, 0, 0, time.UTC)
	if err := database.SaveADSBLolAircraftSnapshot(ctx, now, now, []evidence.Observation{aircraftObservation(now)}); err != nil {
		t.Fatal(err)
	}
	service := newTestService(t, database, &fakeFeed{}, now.Add(2*time.Minute))
	delay, err := service.nextDelay(ctx)
	if err != nil || delay != 3*time.Minute {
		t.Fatalf("restart next delay = %s, %v", delay, err)
	}
}

func newTestService(t *testing.T, repository Repository, feed Feed, now time.Time) *Service {
	t.Helper()
	service, err := NewService(repository, feed, adsblol.Query{Latitude: 12, Longitude: 77, RadiusNM: 20})
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	return service
}

func aircraftObservation(retrievedAt time.Time) evidence.Observation {
	observedAt := retrievedAt.Add(-10 * time.Second)
	validUntil := observedAt.Add(time.Minute)
	return evidence.Observation{
		SchemaVersion: evidence.SchemaVersion, ID: "adsblol:aircraft:abc123",
		Subject: evidence.Subject{Kind: "aircraft", ID: "icao:abc123"}, Claim: "ADSB.lol reports a current aircraft position.",
		Source: evidence.Source{ID: adsblol.SourceID, Name: "ADSB.lol", URL: "https://api.adsb.lol/docs", AttributionURL: adsblol.AttributionURL,
			License: "Open Database License (ODbL) 1.0", TermsURL: adsblol.TermsURL},
		ObservedFrom: observedAt, ObservedTo: observedAt, RetrievedAt: retrievedAt, ValidUntil: &validUntil,
		Location:    &evidence.Location{Latitude: 12.9, Longitude: 77.5},
		Confidence:  evidence.Confidence{Score: 0.75, Basis: "source-reported"},
		Uncertainty: evidence.Uncertainty{Note: "Position age and error bounds are not separately known."},
		Status:      evidence.Status{Availability: "online", Freshness: "current", CheckedAt: retrievedAt},
		Provenance:  evidence.Provenance{Steps: []evidence.ProvenanceStep{{Operation: "source-record"}, {Operation: "normalized"}}},
	}
}
