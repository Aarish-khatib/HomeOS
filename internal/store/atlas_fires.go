package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"homeos/internal/atlas/evidence"
	"homeos/internal/atlas/firms"
)

const (
	MaxStoredFIRMSFireObservations = 1_000
	FIRMSFireRetention             = 72 * time.Hour
)

type AtlasFIRMSFireSourceState struct {
	SourceID      string     `json:"sourceId"`
	LastCheckedAt time.Time  `json:"lastCheckedAt,omitempty"`
	LastSuccessAt time.Time  `json:"lastSuccessAt,omitempty"`
	RetryAfterAt  *time.Time `json:"retryAfterAt,omitempty"`
	Availability  string     `json:"availability"`
	Freshness     string     `json:"freshness"`
	RecordCount   int        `json:"recordCount"`
}

// SaveFIRMSFireSnapshot atomically replaces the most recent validated feed
// data and source state. It never stores raw CSV, request keys, or query areas.
func (s *Store) SaveFIRMSFireSnapshot(ctx context.Context, checkedAt time.Time, observations []evidence.Observation) error {
	if checkedAt.IsZero() || len(observations) > MaxStoredFIRMSFireObservations {
		return errors.New("FIRMS snapshot check time or record count is invalid")
	}
	type row struct{ id, observedAt, retrievedAt, data string }
	encoded := make([]row, len(observations))
	seen := make(map[string]struct{}, len(observations))
	for index, observation := range observations {
		if err := validateFIRMSFireObservation(observation, checkedAt); err != nil {
			return fmt.Errorf("validate FIRMS observation %d: %w", index, err)
		}
		if _, exists := seen[observation.ID]; exists {
			return errors.New("FIRMS snapshot contains duplicate observations")
		}
		seen[observation.ID] = struct{}{}
		data, err := json.Marshal(observation)
		if err != nil || len(data) == 0 || len(data) > evidence.MaxJSONBytes {
			return errors.New("FIRMS evidence record is invalid or too large")
		}
		encoded[index] = row{id: observation.ID, observedAt: timestamp(observation.ObservedFrom),
			retrievedAt: timestamp(observation.RetrievedAt), data: string(data)}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin FIRMS snapshot transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM atlas_firms_fire_observations`); err != nil {
		return fmt.Errorf("replace prior FIRMS snapshot: %w", err)
	}
	for _, record := range encoded {
		if _, err := tx.ExecContext(ctx, `INSERT INTO atlas_firms_fire_observations(observation_id,observed_at,retrieved_at,record_json) VALUES(?,?,?,?)`,
			record.id, record.observedAt, record.retrievedAt, record.data); err != nil {
			return fmt.Errorf("write FIRMS observation: %w", err)
		}
	}
	freshness := "current"
	for _, observation := range observations {
		if checkedAt.Sub(observation.ObservedFrom) > 30*time.Minute {
			freshness = "stale"
			break
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO atlas_firms_fire_state(source_id,last_checked_at,last_success_at,retry_after_at,availability,freshness,record_count)
		VALUES(?,?,?,'','online',?,?) ON CONFLICT(source_id) DO UPDATE SET last_checked_at=excluded.last_checked_at,
		last_success_at=excluded.last_success_at,retry_after_at='',availability='online',freshness=excluded.freshness,record_count=excluded.record_count`,
		firms.SourceID, timestamp(checkedAt), timestamp(checkedAt), freshness, len(encoded)); err != nil {
		return fmt.Errorf("record successful FIRMS snapshot state: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit FIRMS snapshot: %w", err)
	}
	return nil
}

// RecordFIRMSFireFailure preserves observations and marks only fetch state.
func (s *Store) RecordFIRMSFireFailure(ctx context.Context, checkedAt, retryAfter time.Time) error {
	if checkedAt.IsZero() || !retryAfter.IsZero() && (retryAfter.Before(checkedAt) || retryAfter.After(checkedAt.Add(24*time.Hour))) {
		return errors.New("FIRMS failure check or retry time is invalid")
	}
	retry := ""
	if !retryAfter.IsZero() {
		retry = timestamp(retryAfter)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO atlas_firms_fire_state(source_id,last_checked_at,last_success_at,retry_after_at,availability,freshness,record_count)
		VALUES(?,?,'',?,'offline','unknown',0) ON CONFLICT(source_id) DO UPDATE SET
		last_checked_at=excluded.last_checked_at,retry_after_at=excluded.retry_after_at,availability='offline'`,
		firms.SourceID, timestamp(checkedAt), retry)
	if err != nil {
		return fmt.Errorf("record FIRMS refresh failure: %w", err)
	}
	return nil
}

func (s *Store) LoadFIRMSFireSnapshot(ctx context.Context) ([]evidence.Observation, AtlasFIRMSFireSourceState, error) {
	state := AtlasFIRMSFireSourceState{SourceID: firms.SourceID, Availability: "offline", Freshness: "unknown"}
	var checkedAt, successAt, retryAt string
	err := s.db.QueryRowContext(ctx, `SELECT source_id,last_checked_at,last_success_at,retry_after_at,availability,freshness,record_count
		FROM atlas_firms_fire_state WHERE source_id=?`, firms.SourceID).Scan(&state.SourceID, &checkedAt, &successAt, &retryAt,
		&state.Availability, &state.Freshness, &state.RecordCount)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, AtlasFIRMSFireSourceState{}, fmt.Errorf("read FIRMS source state: %w", err)
	}
	if err == nil {
		state.LastCheckedAt, err = time.Parse(time.RFC3339Nano, checkedAt)
		if err != nil {
			return nil, AtlasFIRMSFireSourceState{}, errors.New("stored FIRMS check timestamp is invalid")
		}
		if successAt != "" {
			state.LastSuccessAt, err = time.Parse(time.RFC3339Nano, successAt)
			if err != nil {
				return nil, AtlasFIRMSFireSourceState{}, errors.New("stored FIRMS success timestamp is invalid")
			}
		}
		if retryAt != "" {
			retry, parseErr := time.Parse(time.RFC3339Nano, retryAt)
			if parseErr != nil {
				return nil, AtlasFIRMSFireSourceState{}, errors.New("stored FIRMS retry timestamp is invalid")
			}
			state.RetryAfterAt = &retry
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT record_json FROM atlas_firms_fire_observations ORDER BY observed_at DESC,observation_id LIMIT ?`, MaxStoredFIRMSFireObservations)
	if err != nil {
		return nil, AtlasFIRMSFireSourceState{}, fmt.Errorf("read FIRMS cache: %w", err)
	}
	defer rows.Close()
	observations := make([]evidence.Observation, 0)
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, AtlasFIRMSFireSourceState{}, fmt.Errorf("read FIRMS cache row: %w", err)
		}
		observation, err := evidence.Decode([]byte(data))
		if err != nil || validateFIRMSFireObservation(observation, observation.RetrievedAt) != nil {
			return nil, AtlasFIRMSFireSourceState{}, errors.New("cached FIRMS evidence failed validation")
		}
		observations = append(observations, observation)
	}
	if err := rows.Err(); err != nil {
		return nil, AtlasFIRMSFireSourceState{}, fmt.Errorf("iterate FIRMS cache: %w", err)
	}
	sort.Slice(observations, func(i, j int) bool {
		if observations[i].ObservedFrom.Equal(observations[j].ObservedFrom) {
			return observations[i].ID < observations[j].ID
		}
		return observations[i].ObservedFrom.After(observations[j].ObservedFrom)
	})
	if state.LastCheckedAt.IsZero() {
		if len(observations) != 0 {
			return nil, AtlasFIRMSFireSourceState{}, errors.New("FIRMS observations exist without source state")
		}
	} else if state.RecordCount != len(observations) {
		return nil, AtlasFIRMSFireSourceState{}, errors.New("FIRMS source record count does not match its cache")
	}
	return observations, state, nil
}

func validateFIRMSFireObservation(observation evidence.Observation, checkedAt time.Time) error {
	if err := observation.Validate(); err != nil {
		return err
	}
	if observation.SchemaVersion != evidence.SchemaVersion || observation.Source.ID != firms.SourceID || observation.Source.Name != "NASA FIRMS" ||
		observation.Source.License != "NASA/NOAA public data; product-specific terms apply" || observation.Subject.Kind != "natural-hazard" ||
		observation.Subject.ID != observation.ID || !strings.HasPrefix(observation.ID, "firms:fire:") || observation.Location == nil ||
		observation.Location.AccuracyMetres != nil || observation.RetrievedAt.After(checkedAt.Add(30*time.Second)) || observation.RetrievedAt.Before(checkedAt.Add(-FIRMSFireRetention)) ||
		observation.ObservedFrom.After(checkedAt.Add(30*time.Second)) || checkedAt.Sub(observation.ObservedFrom) > FIRMSFireRetention ||
		!strings.Contains(observation.Uncertainty.Note, "not a location error radius") || !strings.Contains(observation.Uncertainty.Note, "not a confirmed wildfire") {
		return errors.New("FIRMS evidence identity, source, uncertainty, or timestamps are invalid")
	}
	return nil
}
