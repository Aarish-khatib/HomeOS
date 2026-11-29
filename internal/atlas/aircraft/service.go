// Package aircraft serves a durable, replace-only cache of recent aircraft
// observations from one configured area.
package aircraft

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"homeos/internal/atlas/adsblol"
	"homeos/internal/atlas/evidence"
	"homeos/internal/store"
)

const (
	RefreshInterval = 5 * time.Minute
	RefreshTimeout  = 10 * time.Second
	SnapshotLimit   = store.MaxStoredADSBLolAircraft
)

var ErrNoSnapshot = errors.New("no aircraft feed snapshot is available")

type Feed interface {
	FetchSnapshot(context.Context, adsblol.Query) (adsblol.FeedSnapshot, error)
}

type Repository interface {
	SaveADSBLolAircraftSnapshot(context.Context, time.Time, time.Time, []evidence.Observation) error
	RecordADSBLolAircraftFailure(context.Context, time.Time, time.Time) error
	LoadADSBLolAircraftSnapshot(context.Context) ([]evidence.Observation, store.AtlasAircraftSourceState, error)
}

type SourceState struct {
	SourceID        string     `json:"sourceId"`
	Availability    string     `json:"availability"`
	Freshness       string     `json:"freshness"`
	LastCheckedAt   time.Time  `json:"lastCheckedAt,omitempty"`
	LastSuccessAt   time.Time  `json:"lastSuccessAt,omitempty"`
	ProviderCacheAt *time.Time `json:"providerCacheAt,omitempty"`
	RetryAfterAt    *time.Time `json:"retryAfterAt,omitempty"`
	RecordCount     int        `json:"recordCount"`
}

type Snapshot struct {
	Items  []evidence.Observation `json:"items"`
	Source SourceState            `json:"source"`
}

type Service struct {
	repository Repository
	feed       Feed
	query      adsblol.Query
	now        func() time.Time
	interval   time.Duration
	mu         sync.Mutex
}

func NewService(repository Repository, feed Feed, query adsblol.Query) (*Service, error) {
	if repository == nil || feed == nil {
		return nil, errors.New("aircraft service requires a repository and feed")
	}
	if err := query.Validate(); err != nil {
		return nil, err
	}
	return &Service{repository: repository, feed: feed, query: query, now: time.Now, interval: RefreshInterval}, nil
}

func (s *Service) Refresh(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.repository == nil || s.feed == nil {
		return errors.New("aircraft service dependencies are unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fetched, err := s.feed.FetchSnapshot(ctx, s.query)
	checkedAt := s.clock()
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return ctx.Err()
		}
		retryAt := checkedAt.Add(s.refreshInterval())
		var rateLimit *adsblol.RateLimitError
		if errors.As(err, &rateLimit) && rateLimit.RetryAfter > s.refreshInterval() {
			retryAt = checkedAt.Add(rateLimit.RetryAfter)
		}
		failureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		storeErr := s.repository.RecordADSBLolAircraftFailure(failureCtx, checkedAt, retryAt)
		cancel()
		if storeErr != nil {
			return errors.Join(errors.New("aircraft feed refresh failed"), fmt.Errorf("record refresh failure: %w", storeErr))
		}
		return errors.New("aircraft feed refresh failed")
	}
	if fetched.CachedAt.IsZero() {
		return errors.New("aircraft feed returned an invalid provider cache timestamp")
	}
	if err := s.repository.SaveADSBLolAircraftSnapshot(ctx, checkedAt, fetched.CachedAt, fetched.Observations); err != nil {
		return fmt.Errorf("store aircraft snapshot: %w", err)
	}
	return nil
}

// Snapshot is cache-only and never calls the source.
func (s *Service) Snapshot(ctx context.Context) (Snapshot, error) {
	if s.repository == nil {
		return Snapshot{}, errors.New("aircraft repository is unavailable")
	}
	items, stored, err := s.repository.LoadADSBLolAircraftSnapshot(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("load cached aircraft snapshot: %w", err)
	}
	if stored.LastSuccessAt.IsZero() {
		return Snapshot{}, ErrNoSnapshot
	}
	now := s.clock()
	freshness := "current"
	if now.Sub(stored.LastSuccessAt) > 10*time.Minute {
		freshness = "stale"
	}
	availability := stored.Availability
	if availability != "online" {
		availability = "offline"
	}
	state := SourceState{SourceID: stored.SourceID, Availability: availability,
		Freshness: freshness, LastCheckedAt: stored.LastCheckedAt, LastSuccessAt: stored.LastSuccessAt,
		ProviderCacheAt: stored.CacheAt, RetryAfterAt: stored.RetryAfterAt, RecordCount: stored.RecordCount}
	for index := range items {
		items[index].Status.Availability = availability
		items[index].Status.Freshness = combineFreshness(items[index].Status.Freshness,
			assessFreshness(now, items[index].ObservedFrom, items[index].ValidUntil))
		if freshness == "stale" {
			items[index].Status.Freshness = "stale"
		}
		items[index].Status.CheckedAt = stored.LastCheckedAt
	}
	return Snapshot{Items: items, Source: state}, nil
}

// Run respects the persisted poll timestamp after restart and honors the
// provider's Retry-After value before attempting another request.
func (s *Service) Run(ctx context.Context, reportError func(error)) {
	for {
		delay, err := s.nextDelay(ctx)
		if err != nil {
			if reportError != nil && !errors.Is(err, context.Canceled) {
				reportError(err)
			}
			return
		}
		if !wait(ctx, delay) {
			return
		}
		attempt, cancel := context.WithTimeout(ctx, RefreshTimeout)
		err = s.Refresh(attempt)
		cancel()
		if err != nil && reportError != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			reportError(err)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Service) nextDelay(ctx context.Context) (time.Duration, error) {
	_, state, err := s.repository.LoadADSBLolAircraftSnapshot(ctx)
	if err != nil {
		return 0, fmt.Errorf("load aircraft refresh schedule: %w", err)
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

func (s *Service) refreshInterval() time.Duration {
	if s.interval <= 0 {
		return RefreshInterval
	}
	return s.interval
}

func (s *Service) clock() time.Time {
	now := s.now
	if now == nil {
		now = time.Now
	}
	return now().UTC()
}

func assessFreshness(now, observedAt time.Time, validUntil *time.Time) string {
	return evidence.AssessFreshness(now, observedAt, validUntil, time.Minute)
}

func combineFreshness(left, right string) string {
	if left == "stale" || right == "stale" {
		return "stale"
	}
	if left != "current" || right != "current" {
		return "unknown"
	}
	return "current"
}
