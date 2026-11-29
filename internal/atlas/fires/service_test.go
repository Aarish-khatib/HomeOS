package fires

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/atlas/firms"
	"homeos/internal/store"
)

const serviceCSV = "latitude,longitude,bright_ti4,scan,track,acq_date,acq_time,satellite,instrument,confidence,version,bright_ti5,frp,daynight\n" +
	"12.5,77.25,340.1,0.4,0.5,2026-11-15,1234,N20,VIIRS,h,2.0NRT,290.2,3.4,D\n"

func TestRefreshStoresCacheAndSnapshotNeverCallsFeed(t *testing.T) {
	ctx := context.Background()
	repository := openFireTestStore(t)
	now := time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)
	feed := &testFeed{snapshot: testFeedSnapshot(t, now)}
	service, err := NewService(repository, feed, strings.Repeat("a", 32), testArea())
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	if err := service.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if feed.calls != 1 || feed.key != strings.Repeat("a", 32) || feed.area != testArea() {
		t.Fatalf("feed request = %#v", feed)
	}
	feed.err = errors.New("should not be called by cache reads")
	snapshot, err := service.Snapshot(ctx)
	if err != nil || len(snapshot.Items) != 1 || snapshot.Source.Availability != "online" || snapshot.Source.Freshness != "current" || feed.calls != 1 {
		t.Fatalf("cached Snapshot() = %#v, err=%v feed calls=%d", snapshot, err, feed.calls)
	}
	encoded, _ := json.Marshal(snapshot)
	if strings.Contains(string(encoded), strings.Repeat("a", 32)) || strings.Contains(string(encoded), "area") || strings.Contains(string(encoded), "query") {
		t.Fatalf("snapshot disclosed feed configuration: %s", encoded)
	}
}

func TestFailedRefreshPreservesSnapshotAndUsesRetryAfter(t *testing.T) {
	ctx := context.Background()
	repository := openFireTestStore(t)
	firstAt := time.Date(2026, 11, 15, 12, 35, 0, 0, time.UTC)
	feed := &testFeed{snapshot: testFeedSnapshot(t, firstAt)}
	service, err := NewService(repository, feed, strings.Repeat("b", 32), testArea())
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return firstAt }
	if err := service.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	feed.err = &firms.RateLimitError{RetryAfter: 45 * time.Minute}
	service.now = func() time.Time { return firstAt.Add(time.Minute) }
	if err := service.Refresh(ctx); err == nil || strings.Contains(err.Error(), strings.Repeat("b", 32)) {
		t.Fatalf("rate limited refresh error = %v", err)
	}
	snapshot, err := service.Snapshot(ctx)
	if err != nil || len(snapshot.Items) != 1 || snapshot.Source.Availability != "offline" || snapshot.Source.LastSuccessAt != firstAt || snapshot.Source.RetryAfterAt == nil || !snapshot.Source.RetryAfterAt.Equal(firstAt.Add(46*time.Minute)) {
		t.Fatalf("failed refresh cache state = %#v, %v", snapshot, err)
	}
	delay, err := service.nextDelay(ctx)
	if err != nil || delay != 45*time.Minute {
		t.Fatalf("restart delay = %s, %v", delay, err)
	}
}

func TestSnapshotMarksOldSuccessAndItemsStale(t *testing.T) {
	ctx := context.Background()
	repository := openFireTestStore(t)
	observedAt := time.Date(2026, 11, 15, 12, 34, 0, 0, time.UTC)
	checkedAt := observedAt.Add(40 * time.Minute)
	old := testFeedSnapshot(t, observedAt)
	old.Observations[0].Status.Freshness = "stale"
	if err := repository.SaveFIRMSFireSnapshot(ctx, checkedAt, old.Observations); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(repository, &testFeed{}, strings.Repeat("c", 32), testArea())
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return checkedAt.Add(31 * time.Minute) }
	snapshot, err := service.Snapshot(ctx)
	if err != nil || snapshot.Source.Freshness != "stale" || snapshot.Items[0].Status.Freshness != "stale" {
		t.Fatalf("stale snapshot = %#v, %v", snapshot, err)
	}
}

func TestNewServiceRejectsPartialOrInvalidSourceConfiguration(t *testing.T) {
	repository := openFireTestStore(t)
	for _, key := range []string{"", "not-a-key", strings.Repeat("z", 32)} {
		if _, err := NewService(repository, &testFeed{}, key, testArea()); err == nil {
			t.Errorf("NewService accepted invalid key %q", key)
		}
	}
	if _, err := NewService(repository, &testFeed{}, strings.Repeat("a", 32), firms.Area{}); err == nil {
		t.Fatal("NewService accepted invalid area")
	}
}

type testFeed struct {
	snapshot firms.Snapshot
	err      error
	calls    int
	key      string
	area     firms.Area
}

func (f *testFeed) FetchSnapshot(_ context.Context, key string, area firms.Area) (firms.Snapshot, error) {
	f.calls++
	f.key = key
	f.area = area
	return f.snapshot, f.err
}

func openFireTestStore(t *testing.T) *store.Store {
	t.Helper()
	repository, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.Close() })
	return repository
}

func testArea() firms.Area { return firms.Area{West: 72.5, South: 8, East: 82.5, North: 28} }

func testFeedSnapshot(t *testing.T, retrievedAt time.Time) firms.Snapshot {
	t.Helper()
	snapshot, err := firms.ParseSnapshot([]byte(serviceCSV), retrievedAt)
	if err != nil || len(snapshot.Observations) != 1 {
		t.Fatalf("parse service fixture = %#v, %v", snapshot, err)
	}
	return snapshot
}

var _ Repository = (*store.Store)(nil)
