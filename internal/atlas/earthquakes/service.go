// Package earthquakes coordinates periodic USGS refreshes with durable cached
// evidence for authenticated HomeOS readers.
package earthquakes

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/atlas/usgs"
	"homeos/internal/store"
)

const (
	RefreshInterval     = time.Minute
	RefreshTimeout      = 10 * time.Second
	FailureWriteTimeout = 3 * time.Second
	SnapshotLimit       = 5_000
)

var ErrNoSnapshot = errors.New("no successful earthquake feed snapshot is available")

type Feed interface {
	FetchSnapshot(context.Context) (usgs.FeedSnapshot, error)
}

type Repository interface {
	SaveUSGSEarthquakeSnapshot(context.Context, time.Time, time.Time, string, []evidence.Observation) error
	RecordUSGSEarthquakeFailure(context.Context, time.Time) error
	LoadUSGSEarthquakeSnapshot(context.Context, int) ([]evidence.Observation, store.AtlasSourceState, error)
}

type SourceState struct {
	SourceID        string     `json:"sourceId"`
	Availability    string     `json:"availability"`
	Freshness       string     `json:"freshness"`
	LastCheckedAt   time.Time  `json:"lastCheckedAt,omitempty"`
	LastSuccessAt   time.Time  `json:"lastSuccessAt,omitempty"`
	FeedGeneratedAt *time.Time `json:"feedGeneratedAt,omitempty"`
	RecordCount     int        `json:"recordCount"`
}

type Snapshot struct {
	Items  []evidence.Observation `json:"items"`
	Source SourceState            `json:"source"`
}

type Service struct {
	repository Repository
	feed       Feed
	now        func() time.Time
	interval   time.Duration
	mu         sync.Mutex
}

func NewService(repository Repository, feed Feed) (*Service, error) {
	if repository == nil || feed == nil {
		return nil, errors.New("earthquake service requires a repository and feed")
	}
	return &Service{repository: repository, feed: feed, now: time.Now, interval: RefreshInterval}, nil
}

// Refresh fetches and validates one whole feed result. A failed refresh changes
// only availability metadata and keeps the last successful observations.
func (s *Service) Refresh(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.repository == nil || s.feed == nil {
		return errors.New("earthquake service dependencies are unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fetched, err := s.feed.FetchSnapshot(ctx)
	checkedAt := s.clock()
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return ctx.Err()
		}
		failureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FailureWriteTimeout)
		storeErr := s.repository.RecordUSGSEarthquakeFailure(failureCtx, checkedAt)
		cancel()
		if storeErr != nil {
			return errors.Join(fmt.Errorf("fetch USGS earthquake snapshot: %w", err), fmt.Errorf("record failed refresh: %w", storeErr))
		}
		return fmt.Errorf("fetch USGS earthquake snapshot: %w", err)
	}
	if err := s.repository.SaveUSGSEarthquakeSnapshot(ctx, checkedAt, fetched.GeneratedAt, fetched.Freshness, fetched.Observations); err != nil {
		return fmt.Errorf("store USGS earthquake snapshot: %w", err)
	}
	return nil
}

// Snapshot is cache-only. It never invokes the feed and returns an error until
// at least one complete source snapshot has been stored.
func (s *Service) Snapshot(ctx context.Context) (Snapshot, error) {
	if s.repository == nil {
		return Snapshot{}, errors.New("earthquake repository is unavailable")
	}
	items, stored, err := s.repository.LoadUSGSEarthquakeSnapshot(ctx, SnapshotLimit)
	if err != nil {
		return Snapshot{}, fmt.Errorf("load cached earthquake snapshot: %w", err)
	}
	if stored.LastSuccess.IsZero() {
		return Snapshot{}, ErrNoSnapshot
	}
	now := s.clock()
	state := SourceState{SourceID: store.USGSEarthquakeSourceID, Availability: stored.Availability,
		Freshness: combineFreshness(stored.Freshness, assessFreshness(now, stored.LastSuccess)), LastCheckedAt: stored.LastChecked,
		LastSuccessAt: stored.LastSuccess, FeedGeneratedAt: stored.FeedGeneratedAt, RecordCount: stored.RecordCount}
	if state.Availability != "online" {
		state.Availability = "offline"
	}
	for index := range items {
		items[index].Status.Availability = state.Availability
		items[index].Status.Freshness = combineFreshness(stored.Freshness,
			combineFreshness(items[index].Status.Freshness, assessFreshness(now, items[index].RetrievedAt)))
		items[index].Status.CheckedAt = stored.LastChecked
	}
	return Snapshot{Items: items, Source: state}, nil
}

func combineFreshness(sourceFreshness, cacheFreshness string) string {
	if sourceFreshness == "stale" || cacheFreshness == "stale" {
		return "stale"
	}
	if sourceFreshness != "current" || cacheFreshness != "current" {
		return "unknown"
	}
	return "current"
}

// Run performs one immediate attempt, then retries on the source's one-minute
// cadence. Errors can be reported by the caller without stopping the daemon.
func (s *Service) Run(ctx context.Context, reportError func(error)) {
	refresh := func() {
		attempt, cancel := context.WithTimeout(ctx, RefreshTimeout)
		defer cancel()
		if err := s.Refresh(attempt); err != nil && reportError != nil {
			reportError(err)
		}
	}
	refresh()
	interval := s.interval
	if interval <= 0 {
		interval = RefreshInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

func (s *Service) clock() time.Time {
	now := s.now
	if now == nil {
		now = time.Now
	}
	return now().UTC()
}

func assessFreshness(now, retrievedAt time.Time) string {
	if retrievedAt.IsZero() || retrievedAt.After(now.Add(30*time.Second)) {
		return "unknown"
	}
	return evidence.AssessFreshness(now, retrievedAt, nil, 3*time.Minute)
}
