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

	"homeos/internal/atlas/adsblol"
	"homeos/internal/atlas/evidence"
)

const MaxStoredADSBLolAircraft = 1_000

type AtlasAircraftSourceState struct {
	SourceID      string     `json:"sourceId"`
	LastCheckedAt time.Time  `json:"lastCheckedAt,omitempty"`
	LastSuccessAt time.Time  `json:"lastSuccessAt,omitempty"`
	CacheAt       *time.Time `json:"providerCacheAt,omitempty"`
	RetryAfterAt  *time.Time `json:"retryAfterAt,omitempty"`
	Availability  string     `json:"availability"`
	Freshness     string     `json:"freshness"`
	RecordCount   int        `json:"recordCount"`
}

// SaveADSBLolAircraftSnapshot replaces the previous area snapshot and source
// state in one transaction. It never retains aircraft tracks or raw payloads.
func (s *Store) SaveADSBLolAircraftSnapshot(ctx context.Context, checkedAt, cachedAt time.Time, observations []evidence.Observation) error {
	if checkedAt.IsZero() || cachedAt.IsZero() || cachedAt.After(checkedAt.Add(30*time.Second)) ||
		checkedAt.Sub(cachedAt) > 10*time.Minute || len(observations) > MaxStoredADSBLolAircraft {
		return errors.New("ADSB.lol snapshot time or record count is invalid")
	}
	type row struct{ id, observedAt, retrievedAt, data string }
	encoded := make([]row, len(observations))
	seen := make(map[string]struct{}, len(observations))
	for index, observation := range observations {
		if err := validateADSBLolAircraftObservation(observation, checkedAt); err != nil {
			return fmt.Errorf("validate aircraft observation %d: %w", index, err)
		}
		if _, exists := seen[observation.ID]; exists {
			return errors.New("aircraft snapshot contains a duplicate observation")
		}
		seen[observation.ID] = struct{}{}
		data, err := json.Marshal(observation)
		if err != nil || len(data) == 0 || len(data) > evidence.MaxJSONBytes {
			return errors.New("aircraft evidence record is invalid or too large")
		}
		encoded[index] = row{id: observation.ID, observedAt: timestamp(observation.ObservedFrom),
			retrievedAt: timestamp(observation.RetrievedAt), data: string(data)}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin aircraft snapshot transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM atlas_aircraft_observations`); err != nil {
		return fmt.Errorf("replace prior aircraft snapshot: %w", err)
	}
	for _, record := range encoded {
		if _, err := tx.ExecContext(ctx, `INSERT INTO atlas_aircraft_observations(observation_id, observed_at, retrieved_at, record_json) VALUES(?,?,?,?)`,
			record.id, record.observedAt, record.retrievedAt, record.data); err != nil {
			return fmt.Errorf("write aircraft snapshot record: %w", err)
		}
	}
	freshness := "current"
	if checkedAt.Sub(cachedAt) > time.Minute {
		freshness = "stale"
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO atlas_aircraft_state(source_id,last_checked_at,last_success_at,cache_at,retry_after_at,availability,freshness,record_count)
		VALUES(?,?,?,?,?,'online',?,?) ON CONFLICT(source_id) DO UPDATE SET
		last_checked_at=excluded.last_checked_at,last_success_at=excluded.last_success_at,cache_at=excluded.cache_at,
		retry_after_at='',availability='online',freshness=excluded.freshness,record_count=excluded.record_count`,
		adsblol.SourceID, timestamp(checkedAt), timestamp(checkedAt), timestamp(cachedAt), "", freshness, len(encoded)); err != nil {
		return fmt.Errorf("record successful aircraft snapshot state: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit aircraft snapshot: %w", err)
	}
	return nil
}

// RecordADSBLolAircraftFailure marks only source availability and scheduling.
// The last successful snapshot remains readable.
func (s *Store) RecordADSBLolAircraftFailure(ctx context.Context, checkedAt time.Time, retryAfter time.Time) error {
	if checkedAt.IsZero() || !retryAfter.IsZero() && (retryAfter.Before(checkedAt) || retryAfter.After(checkedAt.Add(7*24*time.Hour))) {
		return errors.New("aircraft failure check or retry time is invalid")
	}
	retry := ""
	if !retryAfter.IsZero() {
		retry = timestamp(retryAfter)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO atlas_aircraft_state(source_id,last_checked_at,last_success_at,cache_at,retry_after_at,availability,freshness,record_count)
		VALUES(?,?,'','',?,'offline','unknown',0) ON CONFLICT(source_id) DO UPDATE SET
		last_checked_at=excluded.last_checked_at,retry_after_at=excluded.retry_after_at,availability='offline'`,
		adsblol.SourceID, timestamp(checkedAt), retry)
	if err != nil {
		return fmt.Errorf("record aircraft feed failure: %w", err)
	}
	return nil
}

func (s *Store) LoadADSBLolAircraftSnapshot(ctx context.Context) ([]evidence.Observation, AtlasAircraftSourceState, error) {
	var state AtlasAircraftSourceState
	var checkedAt, successAt, cacheAt, retryAt string
	err := s.db.QueryRowContext(ctx, `SELECT source_id,last_checked_at,last_success_at,cache_at,retry_after_at,availability,freshness,record_count
		FROM atlas_aircraft_state WHERE source_id=?`, adsblol.SourceID).Scan(
		&state.SourceID, &checkedAt, &successAt, &cacheAt, &retryAt, &state.Availability, &state.Freshness, &state.RecordCount)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, AtlasAircraftSourceState{}, fmt.Errorf("read aircraft feed state: %w", err)
	}
	if err == nil {
		state.LastCheckedAt, err = time.Parse(time.RFC3339Nano, checkedAt)
		if err != nil {
			return nil, AtlasAircraftSourceState{}, errors.New("stored aircraft check timestamp is invalid")
		}
		if successAt != "" {
			parsed, parseErr := time.Parse(time.RFC3339Nano, successAt)
			if parseErr != nil {
				return nil, AtlasAircraftSourceState{}, errors.New("stored aircraft success timestamp is invalid")
			}
			state.LastSuccessAt = parsed
		}
		if cacheAt != "" {
			parsed, parseErr := time.Parse(time.RFC3339Nano, cacheAt)
			if parseErr != nil {
				return nil, AtlasAircraftSourceState{}, errors.New("stored aircraft provider timestamp is invalid")
			}
			state.CacheAt = &parsed
		}
		if retryAt != "" {
			parsed, parseErr := time.Parse(time.RFC3339Nano, retryAt)
			if parseErr != nil {
				return nil, AtlasAircraftSourceState{}, errors.New("stored aircraft retry timestamp is invalid")
			}
			state.RetryAfterAt = &parsed
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT record_json FROM atlas_aircraft_observations ORDER BY observed_at DESC, observation_id ASC LIMIT ?`, MaxStoredADSBLolAircraft)
	if err != nil {
		return nil, AtlasAircraftSourceState{}, fmt.Errorf("read aircraft cache: %w", err)
	}
	defer rows.Close()
	observations := make([]evidence.Observation, 0)
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, AtlasAircraftSourceState{}, fmt.Errorf("read aircraft cache row: %w", err)
		}
		observation, err := evidence.Decode([]byte(data))
		if err != nil || validateADSBLolAircraftObservation(observation, observation.RetrievedAt) != nil {
			return nil, AtlasAircraftSourceState{}, errors.New("cached aircraft evidence failed validation")
		}
		observations = append(observations, observation)
	}
	if err := rows.Err(); err != nil {
		return nil, AtlasAircraftSourceState{}, fmt.Errorf("iterate aircraft cache: %w", err)
	}
	sort.Slice(observations, func(i, j int) bool {
		if observations[i].ObservedFrom.Equal(observations[j].ObservedFrom) {
			return observations[i].ID < observations[j].ID
		}
		return observations[i].ObservedFrom.After(observations[j].ObservedFrom)
	})
	if err == nil && state.RecordCount != len(observations) {
		return nil, AtlasAircraftSourceState{}, errors.New("aircraft source record count does not match its cache")
	}
	return observations, state, nil
}

func validateADSBLolAircraftObservation(observation evidence.Observation, retrievedAt time.Time) error {
	if err := observation.Validate(); err != nil {
		return err
	}
	address := strings.TrimPrefix(observation.ID, "adsblol:aircraft:")
	if observation.SchemaVersion != evidence.SchemaVersion || observation.Source.ID != adsblol.SourceID ||
		observation.Subject.Kind != "aircraft" || observation.Subject.ID != "icao:"+address || len(address) != 6 ||
		observation.Source.License != "Open Database License (ODbL) 1.0" || observation.RetrievedAt.After(retrievedAt) ||
		retrievedAt.Sub(observation.RetrievedAt) > 10*time.Minute {
		return errors.New("aircraft evidence identity, license, or retrieval time is invalid")
	}
	for _, character := range address {
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
			return errors.New("aircraft transponder identity is invalid")
		}
	}
	return nil
}
