// Package disasters serves GDACS natural-hazard events from a bounded,
// durable cache. Reads never contact the upstream feed.
package disasters

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/atlas/gdacs"
	"homeos/internal/store"
)

const (
	RefreshInterval     = 6 * time.Minute
	RefreshTimeout      = 10 * time.Second
	FailureWriteTimeout = 3 * time.Second
	CacheStaleAfter     = 12 * time.Minute
)

var ErrNoSnapshot = errors.New("no successful GDACS disaster snapshot is available")

type Feed interface {
	FetchSnapshot(context.Context) (gdacs.Snapshot, error)
}

type Repository interface {
	SaveGDACSDisasterSnapshot(context.Context, time.Time, []evidence.Observation) error
	RecordGDACSDisasterFailure(context.Context, time.Time, time.Time) error
	LoadGDACSDisasterSnapshot(context.Context) ([]evidence.Observation, store.AtlasGDACSDisasterSourceState, error)
}

type SourceState struct {
	SourceID      string     `json:"sourceId"`
	Availability  string     `json:"availability"`
	Freshness     string     `json:"freshness"`
	LastCheckedAt time.Time  `json:"lastCheckedAt,omitempty"`
	LastSuccessAt time.Time  `json:"lastSuccessAt,omitempty"`
	RetryAfterAt  *time.Time `json:"retryAfterAt,omitempty"`
	RecordCount   int        `json:"recordCount"`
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
		return nil, errors.New("GDACS disaster service requires a repository and feed")
	}
	return &Service{repository: repository, feed: feed, now: time.Now, interval: RefreshInterval}, nil
}

// Refresh serializes feed requests, bounds their duration, and only publishes
// a complete normalized snapshot. Failed requests retain the prior snapshot.
func (s *Service) Refresh(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.repository == nil || s.feed == nil {
		return errors.New("GDACS disaster service dependencies are unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fetchCtx, cancelFetch := context.WithTimeout(ctx, RefreshTimeout)
	fetched, fetchErr := s.feed.FetchSnapshot(fetchCtx)
	cancelFetch()
	checkedAt := s.clock()
	if fetchErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return s.recordFailure(ctx, checkedAt, errors.New("GDACS disaster feed refresh failed"))
	}
	if fetched.RetrievedAt.IsZero() || fetched.RetrievedAt.After(checkedAt.Add(30*time.Second)) ||
		fetched.RetrievedAt.Before(checkedAt.Add(-RefreshTimeout)) || len(fetched.Observations) > store.MaxStoredGDACSObservations {
		return s.recordFailure(ctx, checkedAt, errors.New("GDACS disaster feed returned an invalid snapshot"))
	}
	if err := s.repository.SaveGDACSDisasterSnapshot(ctx, checkedAt, fetched.Observations); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return s.recordFailure(ctx, checkedAt, errors.New("store GDACS disaster snapshot failed"))
	}
	return nil
}

func (s *Service) recordFailure(ctx context.Context, checkedAt time.Time, cause error) error {
	retryAt := checkedAt.Add(s.refreshInterval())
	failureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FailureWriteTimeout)
	storeErr := s.repository.RecordGDACSDisasterFailure(failureCtx, checkedAt, retryAt)
	cancel()
	if storeErr != nil {
		return errors.Join(cause, fmt.Errorf("record refresh failure: %w", storeErr))
	}
	return cause
}

// Snapshot reads only persisted data. It never invokes the feed.
func (s *Service) Snapshot(ctx context.Context) (Snapshot, error) {
	if s.repository == nil {
		return Snapshot{}, errors.New("GDACS disaster repository is unavailable")
	}
	items, stored, err := s.repository.LoadGDACSDisasterSnapshot(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("load cached GDACS disaster snapshot: %w", err)
	}
	if stored.LastSuccessAt.IsZero() {
		return Snapshot{}, ErrNoSnapshot
	}
	if len(items) != stored.RecordCount || len(items) > store.MaxStoredGDACSObservations {
		return Snapshot{}, errors.New("cached GDACS disaster snapshot has an invalid record count")
	}
	now := s.clock()
	freshness := stored.Freshness
	if freshness != "current" && freshness != "stale" {
		freshness = "unknown"
	}
	if now.Sub(stored.LastSuccessAt) > CacheStaleAfter || stored.LastSuccessAt.After(now.Add(30*time.Second)) {
		freshness = "stale"
	}
	availability := stored.Availability
	if availability != "online" {
		availability = "offline"
	}
	state := SourceState{SourceID: store.GDACSSourceID, Availability: availability, Freshness: freshness,
		LastCheckedAt: stored.LastCheckedAt, LastSuccessAt: stored.LastSuccessAt,
		RetryAfterAt: stored.RetryAfterAt, RecordCount: stored.RecordCount}
	for i := range items {
		items[i].Status.Availability = availability
		items[i].Status.Freshness = combineFreshness(freshness, items[i].Status.Freshness)
		if now.Sub(items[i].RetrievedAt) > CacheStaleAfter || items[i].RetrievedAt.After(now.Add(30*time.Second)) {
			items[i].Status.Freshness = "stale"
		}
		items[i].Status.CheckedAt = stored.LastCheckedAt
	}
	return Snapshot{Items: items, Source: state}, nil
}

// Run resumes from persisted polling timestamps, then retries on the source's
// documented six-minute cadence. It performs no work if it is never started.
func (s *Service) Run(ctx context.Context, reportError func(error)) {
	for {
		delay, err := s.nextDelay(ctx)
		if err != nil {
			if reportError != nil && !errors.Is(err, context.Canceled) {
				reportError(err)
			}
			if ctx.Err() != nil {
				return
			}
			if !wait(ctx, RefreshInterval) {
				return
			}
			continue
		}
		if !wait(ctx, delay) {
			return
		}
		if err := s.Refresh(ctx); err != nil && reportError != nil && !errors.Is(err, context.Canceled) {
			reportError(err)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Service) nextDelay(ctx context.Context) (time.Duration, error) {
	_, state, err := s.repository.LoadGDACSDisasterSnapshot(ctx)
	if err != nil {
		return 0, fmt.Errorf("load GDACS disaster refresh schedule: %w", err)
	}
	if state.LastCheckedAt.IsZero() {
		return 0, nil
	}
	nextAt := state.LastCheckedAt.Add(s.refreshInterval())
	if state.RetryAfterAt != nil && state.RetryAfterAt.After(nextAt) {
		nextAt = *state.RetryAfterAt
	}
	delay := nextAt.Sub(s.clock())
	if delay < 0 {
		return 0, nil
	}
	return delay, nil
}

func (s *Service) clock() time.Time {
	now := s.now
	if now == nil {
		now = time.Now
	}
	return now().UTC()
}

func (s *Service) refreshInterval() time.Duration {
	if s.interval <= 0 {
		return RefreshInterval
	}
	return s.interval
}

func combineFreshness(source, record string) string {
	if source == "stale" || record == "stale" {
		return "stale"
	}
	if source != "current" || record != "current" {
		return "unknown"
	}
	return "current"
}

func wait(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}
