// Package fires coordinates a bounded NASA FIRMS feed with its durable,
// cache-only Atlas read model.
package fires

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/atlas/firms"
	"homeos/internal/store"
)

const (
	RefreshInterval     = 15 * time.Minute
	RefreshTimeout      = 12 * time.Second
	FailureWriteTimeout = 3 * time.Second
	SnapshotLimit       = store.MaxStoredFIRMSFireObservations
	FreshnessWindow     = 30 * time.Minute
)

var ErrNoSnapshot = errors.New("no successful FIRMS fire snapshot is available")

type Feed interface {
	FetchSnapshot(context.Context, string, firms.Area) (firms.Snapshot, error)
}

type Repository interface {
	SaveFIRMSFireSnapshot(context.Context, time.Time, []evidence.Observation) error
	RecordFIRMSFireFailure(context.Context, time.Time, time.Time) error
	LoadFIRMSFireSnapshot(context.Context) ([]evidence.Observation, store.AtlasFIRMSFireSourceState, error)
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
	mapKey     string
	area       firms.Area
	now        func() time.Time
	interval   time.Duration
	mu         sync.Mutex
}

func NewService(repository Repository, feed Feed, mapKey string, area firms.Area) (*Service, error) {
	if repository == nil || feed == nil {
		return nil, errors.New("FIRMS service requires a repository and feed")
	}
	if err := validateFIRMSConfiguration(mapKey, area); err != nil {
		return nil, err
	}
	return &Service{repository: repository, feed: feed, mapKey: mapKey, area: area, now: time.Now, interval: RefreshInterval}, nil
}

func (s *Service) Refresh(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	fetched, fetchErr := s.feed.FetchSnapshot(ctx, s.mapKey, s.area)
	checkedAt := s.clock()
	if fetchErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		retryAt := checkedAt.Add(s.refreshInterval())
		var rateLimit *firms.RateLimitError
		if errors.As(fetchErr, &rateLimit) && rateLimit.RetryAfter > s.refreshInterval() {
			retryAt = checkedAt.Add(rateLimit.RetryAfter)
		}
		failureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FailureWriteTimeout)
		storeErr := s.repository.RecordFIRMSFireFailure(failureCtx, checkedAt, retryAt)
		cancel()
		if storeErr != nil {
			return errors.Join(errors.New("FIRMS refresh failed"), fmt.Errorf("record refresh failure: %w", storeErr))
		}
		return errors.New("FIRMS refresh failed")
	}
	if fetched.RetrievedAt.IsZero() || fetched.RetrievedAt.After(checkedAt.Add(30*time.Second)) || checkedAt.Sub(fetched.RetrievedAt) > 10*time.Second {
		return errors.New("FIRMS feed returned an invalid retrieval timestamp")
	}
	for index := range fetched.Observations {
		fetched.Observations[index].Status.CheckedAt = checkedAt
	}
	if err := s.repository.SaveFIRMSFireSnapshot(ctx, checkedAt, fetched.Observations); err != nil {
		return fmt.Errorf("store FIRMS snapshot: %w", err)
	}
	return nil
}

// Snapshot reads only the local store; it never calls the upstream feed.
func (s *Service) Snapshot(ctx context.Context) (Snapshot, error) {
	if s.repository == nil {
		return Snapshot{}, errors.New("FIRMS repository is unavailable")
	}
	items, stored, err := s.repository.LoadFIRMSFireSnapshot(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("load cached FIRMS snapshot: %w", err)
	}
	if stored.LastSuccessAt.IsZero() {
		return Snapshot{}, ErrNoSnapshot
	}
	now := s.clock()
	freshness := "current"
	if now.Sub(stored.LastSuccessAt) > FreshnessWindow {
		freshness = "stale"
	}
	availability := stored.Availability
	if availability != "online" {
		availability = "offline"
	}
	for index := range items {
		items[index].Status.Availability = availability
		items[index].Status.CheckedAt = stored.LastCheckedAt
		itemFreshness := evidence.AssessFreshness(now, items[index].ObservedFrom, nil, FreshnessWindow)
		items[index].Status.Freshness = combineFreshness(items[index].Status.Freshness, itemFreshness)
		if freshness == "stale" {
			items[index].Status.Freshness = "stale"
		}
	}
	return Snapshot{Items: items, Source: SourceState{SourceID: stored.SourceID, Availability: availability,
		Freshness: freshness, LastCheckedAt: stored.LastCheckedAt, LastSuccessAt: stored.LastSuccessAt,
		RetryAfterAt: stored.RetryAfterAt, RecordCount: stored.RecordCount}}, nil
}

// Run waits for the persisted minimum interval before refreshing after restart.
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
	_, state, err := s.repository.LoadFIRMSFireSnapshot(ctx)
	if err != nil {
		return 0, fmt.Errorf("load FIRMS refresh schedule: %w", err)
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

func validateFIRMSConfiguration(mapKey string, area firms.Area) error {
	if len(mapKey) != 32 {
		return errors.New("FIRMS MAP_KEY is invalid")
	}
	for _, character := range mapKey {
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f' || character >= 'A' && character <= 'F') {
			return errors.New("FIRMS MAP_KEY is invalid")
		}
	}
	if err := area.Validate(); err != nil {
		return errors.New("FIRMS area is invalid")
	}
	return nil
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
