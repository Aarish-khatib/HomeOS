package earthquakes

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/atlas/usgs"
	"homeos/internal/store"
)

type fakeFeed struct {
	mu        sync.Mutex
	fetch     func(context.Context) (usgs.FeedSnapshot, error)
	calls     int
	active    int
	maxActive int
}

func (f *fakeFeed) FetchSnapshot(ctx context.Context) (usgs.FeedSnapshot, error) {
	f.mu.Lock()
	f.calls++
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	fetch := f.fetch
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.active--; f.mu.Unlock() }()
	return fetch(ctx)
}

func (f *fakeFeed) callCounts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.maxActive
}

type fakeRepository struct {
	mu      sync.Mutex
	items   []evidence.Observation
	state   store.AtlasSourceState
	saveErr error
}

func (r *fakeRepository) SaveUSGSEarthquakeSnapshot(_ context.Context, at, generatedAt time.Time, freshness string, records []evidence.Observation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.saveErr != nil {
		return r.saveErr
	}
	r.items = append([]evidence.Observation(nil), records...)
	r.state = store.AtlasSourceState{SourceID: store.USGSEarthquakeSourceID, Availability: "online", LastChecked: at, LastSuccess: at, Freshness: freshness, RecordCount: len(records)}
	if !generatedAt.IsZero() {
		r.state.FeedGeneratedAt = &generatedAt
	}
	return nil
}

func (r *fakeRepository) RecordUSGSEarthquakeFailure(_ context.Context, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.SourceID = store.USGSEarthquakeSourceID
	r.state.Availability = "offline"
	r.state.LastChecked = at
	return nil
}

func (r *fakeRepository) LoadUSGSEarthquakeSnapshot(context.Context, int) ([]evidence.Observation, store.AtlasSourceState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]evidence.Observation(nil), r.items...), r.state, nil
}

func TestServiceRefreshAndSnapshotNeverFetchOnRead(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	repository := &fakeRepository{}
	var calls atomic.Int32
	feed := &fakeFeed{fetch: func(context.Context) (usgs.FeedSnapshot, error) {
		calls.Add(1)
		return testFeedSnapshot(now, []evidence.Observation{serviceObservation(now)}), nil
	}}
	service, err := NewService(repository, feed)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	if snapshot, err := service.Snapshot(context.Background()); !errors.Is(err, ErrNoSnapshot) || len(snapshot.Items) != 0 {
		t.Fatalf("empty cache = %#v, %v", snapshot, err)
	}
	if calls.Load() != 0 {
		t.Fatal("cache read performed a network fetch")
	}
	if err := service.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := service.Snapshot(context.Background())
	if err != nil || len(snapshot.Items) != 1 || snapshot.Source.Availability != "online" || snapshot.Items[0].Status.Availability != "online" {
		t.Fatalf("cached snapshot = %#v, %v", snapshot, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("feed calls = %d, want one explicit refresh", calls.Load())
	}
}

func TestServiceFailedRefreshPreservesAndMarksCachedDataOffline(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	repository := &fakeRepository{items: []evidence.Observation{serviceObservation(now.Add(-time.Minute))}, state: store.AtlasSourceState{
		SourceID: store.USGSEarthquakeSourceID, Availability: "online", LastChecked: now.Add(-time.Minute), LastSuccess: now.Add(-time.Minute), Freshness: "current", RecordCount: 1,
	}}
	feed := &fakeFeed{fetch: func(context.Context) (usgs.FeedSnapshot, error) {
		return usgs.FeedSnapshot{}, errors.New("network unavailable")
	}}
	service, err := NewService(repository, feed)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	if err := service.Refresh(context.Background()); err == nil {
		t.Fatal("failed feed refresh returned success")
	}
	snapshot, err := service.Snapshot(context.Background())
	if err != nil || len(snapshot.Items) != 1 || snapshot.Source.Availability != "offline" || snapshot.Items[0].Status.Availability != "offline" || snapshot.Items[0].Status.Freshness != "current" {
		t.Fatalf("offline cached snapshot = %#v, %v", snapshot, err)
	}
	if !snapshot.Source.LastSuccessAt.Equal(now.Add(-time.Minute)) || !snapshot.Source.LastCheckedAt.Equal(now) {
		t.Fatalf("source state lost successful-check history: %#v", snapshot.Source)
	}
}

func TestServiceRefreshDeadlineMarksCachedDataOffline(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	repository := &fakeRepository{items: []evidence.Observation{serviceObservation(now)}, state: store.AtlasSourceState{
		SourceID: store.USGSEarthquakeSourceID, Availability: "online", LastChecked: now, LastSuccess: now, Freshness: "current", RecordCount: 1,
	}}
	started := make(chan struct{})
	feed := &fakeFeed{fetch: func(ctx context.Context) (usgs.FeedSnapshot, error) {
		close(started)
		<-ctx.Done()
		return usgs.FeedSnapshot{}, ctx.Err()
	}}
	service, err := NewService(repository, feed)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now.Add(time.Second) }
	expired, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	refreshDone := make(chan error, 1)
	go func() { refreshDone <- service.Refresh(expired) }()
	<-started
	if err := <-refreshDone; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline refresh error = %v, want deadline exceeded", err)
	}
	snapshot, err := service.Snapshot(context.Background())
	if err != nil || len(snapshot.Items) != 1 || snapshot.Source.Availability != "offline" || !snapshot.Source.LastSuccessAt.Equal(now) {
		t.Fatalf("deadline should mark cached data offline and preserve it: %#v, %v", snapshot, err)
	}
}

func TestServiceSnapshotMarksOldCacheStale(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	repository := &fakeRepository{items: []evidence.Observation{serviceObservation(now.Add(-4 * time.Minute))}, state: store.AtlasSourceState{
		SourceID: store.USGSEarthquakeSourceID, Availability: "offline", LastChecked: now, LastSuccess: now.Add(-4 * time.Minute), Freshness: "current", RecordCount: 1,
	}}
	service, err := NewService(repository, &fakeFeed{fetch: func(context.Context) (usgs.FeedSnapshot, error) { return usgs.FeedSnapshot{Freshness: "unknown"}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	snapshot, err := service.Snapshot(context.Background())
	if err != nil || snapshot.Source.Freshness != "stale" || snapshot.Items[0].Status.Freshness != "stale" {
		t.Fatalf("old cache freshness = %#v, %v", snapshot, err)
	}
}

func TestServicePreservesUpstreamStaleFreshness(t *testing.T) {
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	repository := &fakeRepository{}
	feed := &fakeFeed{fetch: func(context.Context) (usgs.FeedSnapshot, error) {
		return usgs.FeedSnapshot{Observations: []evidence.Observation{serviceObservation(now)},
			GeneratedAt: now.Add(-10 * time.Minute), RetrievedAt: now, Freshness: "stale"}, nil
	}}
	service, err := NewService(repository, feed)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	if err := service.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := service.Snapshot(context.Background())
	if err != nil || snapshot.Source.Freshness != "stale" || len(snapshot.Items) != 1 || snapshot.Items[0].Status.Freshness != "stale" {
		t.Fatalf("upstream stale freshness was not retained: %#v, %v", snapshot, err)
	}
}

func TestServiceRunRefreshesImmediatelyAndStopsOnCancellation(t *testing.T) {
	repository := &fakeRepository{}
	called := make(chan struct{}, 4)
	feed := &fakeFeed{fetch: func(context.Context) (usgs.FeedSnapshot, error) {
		called <- struct{}{}
		return usgs.FeedSnapshot{Freshness: "current"}, nil
	}}
	service, err := NewService(repository, feed)
	if err != nil {
		t.Fatal(err)
	}
	service.interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { service.Run(ctx, nil); close(done) }()
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("service did not refresh immediately")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("service did not stop after context cancellation")
	}
}

func TestServiceRefreshesAreSerialized(t *testing.T) {
	repository := &fakeRepository{}
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	feed := &fakeFeed{fetch: func(context.Context) (usgs.FeedSnapshot, error) {
		started <- struct{}{}
		<-release
		return usgs.FeedSnapshot{Freshness: "current"}, nil
	}}
	service, err := NewService(repository, feed)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return time.Now().UTC() }
	firstDone := make(chan error, 1)
	secondDone := make(chan error, 1)
	go func() { firstDone <- service.Refresh(context.Background()) }()
	<-started
	go func() { secondDone <- service.Refresh(context.Background()) }()
	time.Sleep(10 * time.Millisecond)
	calls, maxActive := feed.callCounts()
	if calls != 1 || maxActive != 1 {
		close(release)
		t.Fatalf("concurrent refreshes were not serialized: calls=%d max=%d", calls, maxActive)
	}
	release <- struct{}{}
	<-started
	release <- struct{}{}
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
}

func TestServiceUsesRealSQLiteSnapshotRepository(t *testing.T) {
	database, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Now().UTC().Truncate(time.Millisecond)
	service, err := NewService(database, &fakeFeed{fetch: func(context.Context) (usgs.FeedSnapshot, error) {
		return testFeedSnapshot(now, []evidence.Observation{serviceObservation(now)}), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now.Add(time.Second) }
	if err := service.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := service.Snapshot(context.Background())
	if err != nil || len(snapshot.Items) != 1 || snapshot.Source.RecordCount != 1 {
		t.Fatalf("SQLite-backed snapshot = %#v, %v", snapshot, err)
	}
}

func testFeedSnapshot(at time.Time, items []evidence.Observation) usgs.FeedSnapshot {
	return usgs.FeedSnapshot{Observations: items, GeneratedAt: at, RetrievedAt: at, Freshness: "current"}
}

func serviceObservation(retrievedAt time.Time) evidence.Observation {
	return evidence.Observation{
		SchemaVersion: evidence.SchemaVersion, ID: "usgs:earthquake:service-test",
		Subject: evidence.Subject{Kind: "natural-hazard", ID: "usgs:service-test"},
		Claim:   "M 2.5 - Service test", Source: evidence.Source{ID: store.USGSEarthquakeSourceID,
			Name: "USGS Earthquake Hazards Program", URL: "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson",
			AttributionURL: "https://www.usgs.gov/information-policies-and-instructions/acknowledging-or-crediting-usgs",
			TermsURL:       "https://www.usgs.gov/information-policies-and-instructions/copyrights-and-credits", License: "USGS public-domain information; verify third-party material"},
		ObservedFrom: retrievedAt.Add(-time.Minute), ObservedTo: retrievedAt.Add(-time.Minute), RetrievedAt: retrievedAt,
		Location: &evidence.Location{Latitude: 0, Longitude: 0}, Confidence: evidence.Confidence{Score: 1, Basis: "source-reported"},
		Uncertainty: evidence.Uncertainty{Note: "The summary feed does not provide numeric accuracy."},
		Status:      evidence.Status{Availability: "online", Freshness: "current", CheckedAt: retrievedAt},
		Provenance:  evidence.Provenance{Steps: []evidence.ProvenanceStep{{Operation: "source-record"}, {Operation: "normalized", InputEvidenceIDs: []string{"usgs:service-test"}}}},
	}
}
