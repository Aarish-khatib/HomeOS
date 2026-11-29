package disasters

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/atlas/gdacs"
	"homeos/internal/store"
)

type memoryRepository struct {
	mu         sync.Mutex
	items      []evidence.Observation
	state      store.AtlasGDACSDisasterSourceState
	saves      int
	failures   int
	loadCalls  int
	saveErr    error
	failureErr error
}

func (r *memoryRepository) SaveGDACSDisasterSnapshot(_ context.Context, checkedAt time.Time, items []evidence.Observation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.saveErr != nil {
		return r.saveErr
	}
	r.saves++
	r.items = append([]evidence.Observation{}, items...)
	r.state = store.AtlasGDACSDisasterSourceState{SourceID: store.GDACSSourceID, LastCheckedAt: checkedAt,
		LastSuccessAt: checkedAt, Availability: "online", Freshness: "current", RecordCount: len(items)}
	for _, item := range items {
		if item.Status.Freshness != "current" {
			r.state.Freshness = "stale"
		}
	}
	return nil
}

func (r *memoryRepository) RecordGDACSDisasterFailure(_ context.Context, checkedAt, retryAt time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failureErr != nil {
		return r.failureErr
	}
	r.failures++
	r.state.LastCheckedAt = checkedAt
	r.state.RetryAfterAt = &retryAt
	r.state.Availability = "offline"
	return nil
}

func (r *memoryRepository) LoadGDACSDisasterSnapshot(context.Context) ([]evidence.Observation, store.AtlasGDACSDisasterSourceState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loadCalls++
	return append([]evidence.Observation{}, r.items...), r.state, nil
}

type fakeFeed struct {
	mu    sync.Mutex
	call  func(context.Context) (gdacs.Snapshot, error)
	calls int
}

func (f *fakeFeed) FetchSnapshot(ctx context.Context) (gdacs.Snapshot, error) {
	f.mu.Lock()
	f.calls++
	call := f.call
	f.mu.Unlock()
	if call != nil {
		return call(ctx)
	}
	items, err := testObservations(time.Now().UTC())
	return gdacs.Snapshot{Observations: items, RetrievedAt: time.Now().UTC()}, err
}

func TestRefreshSavesSnapshotAndSnapshotIsCacheOnly(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	items, err := testObservations(now)
	if err != nil {
		t.Fatal(err)
	}
	repository := &memoryRepository{}
	feed := &fakeFeed{call: func(context.Context) (gdacs.Snapshot, error) {
		return gdacs.Snapshot{Observations: items, RetrievedAt: now}, nil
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
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Items) != 1 || snapshot.Source.Availability != "online" || snapshot.Source.Freshness != "current" || snapshot.Source.RecordCount != 1 {
		t.Fatalf("unexpected cached snapshot: %+v", snapshot)
	}
	feed.mu.Lock()
	feedCalls := feed.calls
	feed.mu.Unlock()
	if feedCalls != 1 {
		t.Fatalf("cache-only Snapshot called feed, calls=%d", feedCalls)
	}
}

func TestFailedRefreshRetainsPriorSnapshotAndMarksOffline(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	items, err := testObservations(now)
	if err != nil {
		t.Fatal(err)
	}
	repository := &memoryRepository{items: items, state: store.AtlasGDACSDisasterSourceState{
		SourceID: store.GDACSSourceID, LastCheckedAt: now.Add(-RefreshInterval), LastSuccessAt: now.Add(-RefreshInterval),
		Availability: "online", Freshness: "current", RecordCount: 1,
	}}
	feed := &fakeFeed{call: func(context.Context) (gdacs.Snapshot, error) {
		return gdacs.Snapshot{}, errors.New("provider unavailable")
	}}
	service, _ := NewService(repository, feed)
	service.now = func() time.Time { return now }
	if err := service.Refresh(context.Background()); err == nil {
		t.Fatal("expected failed refresh error")
	}
	snapshot, err := service.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Items) != 1 || snapshot.Items[0].ID != items[0].ID || snapshot.Source.Availability != "offline" {
		t.Fatalf("failure did not preserve prior cache and mark offline: %+v", snapshot)
	}
	if repository.failures != 1 || repository.saves != 0 || repository.state.RetryAfterAt == nil || !repository.state.RetryAfterAt.Equal(now.Add(RefreshInterval)) {
		t.Fatalf("unexpected failure scheduling state: %+v failures=%d saves=%d", repository.state, repository.failures, repository.saves)
	}
}

func TestSnapshotRequiresAStoredSuccess(t *testing.T) {
	service, err := NewService(&memoryRepository{}, &fakeFeed{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Snapshot(context.Background()); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("Snapshot error = %v, want ErrNoSnapshot", err)
	}
}

func TestNextDelayUsesPersistedSixMinuteCadenceAndRetryTime(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	checkedAt := now.Add(-2 * time.Minute)
	retryAt := now.Add(5 * time.Minute)
	repository := &memoryRepository{state: store.AtlasGDACSDisasterSourceState{
		SourceID: store.GDACSSourceID, LastCheckedAt: checkedAt, RetryAfterAt: &retryAt,
	}}
	service, err := NewService(repository, &fakeFeed{})
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	delay, err := service.nextDelay(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if delay != 5*time.Minute {
		t.Fatalf("next delay = %s, want retry-after 5m", delay)
	}
	repository.state.RetryAfterAt = nil
	delay, err = service.nextDelay(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if delay != 4*time.Minute {
		t.Fatalf("next delay = %s, want remaining persisted cadence 4m", delay)
	}
}

func TestRefreshBoundsFeedCallAndDoesNotReplaceOnInvalidSnapshot(t *testing.T) {
	now := time.Now().UTC()
	repository := &memoryRepository{}
	feed := &fakeFeed{call: func(ctx context.Context) (gdacs.Snapshot, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > RefreshTimeout {
			t.Fatalf("feed context deadline %v does not enforce %s", deadline, RefreshTimeout)
		}
		return gdacs.Snapshot{}, nil
	}}
	service, _ := NewService(repository, feed)
	service.now = func() time.Time { return now }
	if err := service.Refresh(context.Background()); err == nil {
		t.Fatal("expected invalid empty retrieval time to be rejected")
	}
	if repository.saves != 0 || repository.failures != 1 || repository.state.RetryAfterAt == nil {
		t.Fatalf("invalid successful response changed repository: saves=%d failures=%d", repository.saves, repository.failures)
	}
}

func TestConcurrentRefreshesAreSerialized(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	feed := &fakeFeed{call: func(context.Context) (gdacs.Snapshot, error) {
		entered <- struct{}{}
		<-release
		return gdacs.Snapshot{RetrievedAt: time.Now().UTC()}, nil
	}}
	service, _ := NewService(&memoryRepository{}, feed)
	var wg sync.WaitGroup
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			_ = service.Refresh(context.Background())
		}()
	}
	<-entered
	select {
	case <-entered:
		t.Fatal("second feed call began before first refresh completed")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	wg.Wait()
}

func testObservations(retrieved time.Time) ([]evidence.Observation, error) {
	const item = `<item><title>Earthquake Example</title><description>Model-derived estimate.</description><guid>EQ1578046</guid><link>https://www.gdacs.org/report.aspx?eventid=1578046</link><dc:subject>Earthquake</dc:subject><gdacs:fromdate>Wed, 18 Nov 2026 19:14:23 GMT</gdacs:fromdate><gdacs:todate>Wed, 18 Nov 2026 20:14:23 GMT</gdacs:todate><gdacs:iscurrent>true</gdacs:iscurrent><georss:point>-57.7514 -146.746</georss:point></item>`
	feed := []byte(`<rss version="2.0" xmlns:gdacs="http://www.gdacs.org" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:georss="http://www.georss.org/georss"><channel>` + item + `</channel></rss>`)
	return gdacs.ParseSnapshot(feed, retrieved)
}
