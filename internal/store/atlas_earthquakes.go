package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"homeos/internal/atlas/evidence"
)

const (
	USGSEarthquakeSourceID    = "usgs-earthquakes"
	MaxUSGSObservationBatch   = 5_000
	MaxStoredUSGSObservations = 10_000
	USGSObservationRetention  = 7 * 24 * time.Hour
)

type AtlasSourceState struct {
	SourceID        string     `json:"sourceId"`
	LastChecked     time.Time  `json:"lastCheckedAt"`
	LastSuccess     time.Time  `json:"lastSuccessAt"`
	FeedGeneratedAt *time.Time `json:"feedGeneratedAt,omitempty"`
	Freshness       string     `json:"freshness"`
	Availability    string     `json:"availability"`
	RecordCount     int        `json:"recordCount"`
}

// SaveUSGSEarthquakeSnapshot validates and atomically upserts a complete
// adapter result, prunes expired rows, and marks the source online.
func (s *Store) SaveUSGSEarthquakeSnapshot(ctx context.Context, retrievedAt, generatedAt time.Time, freshness string, records []evidence.Observation) error {
	if retrievedAt.IsZero() || len(records) > MaxUSGSObservationBatch || freshness != "current" && freshness != "stale" && freshness != "unknown" || !generatedAt.IsZero() && generatedAt.After(retrievedAt.Add(30*time.Second)) {
		return errors.New("USGS earthquake snapshot time or record count is invalid")
	}
	type encodedRecord struct {
		id, observedAt, retrievedAt, json string
	}
	encoded := make([]encodedRecord, len(records))
	seen := make(map[string]struct{}, len(records))
	for index, record := range records {
		if err := validateUSGSObservation(record, retrievedAt); err != nil {
			return fmt.Errorf("validate USGS earthquake record %d: %w", index, err)
		}
		if _, exists := seen[record.ID]; exists {
			return fmt.Errorf("USGS earthquake snapshot contains duplicate ID %q", record.ID)
		}
		seen[record.ID] = struct{}{}
		data, err := json.Marshal(record)
		if err != nil {
			return fmt.Errorf("encode USGS earthquake record: %w", err)
		}
		if len(data) == 0 || len(data) > evidence.MaxJSONBytes {
			return errors.New("USGS earthquake record exceeds the evidence size limit")
		}
		encoded[index] = encodedRecord{id: record.ID, observedAt: timestamp(record.ObservedFrom), retrievedAt: timestamp(record.RetrievedAt), json: string(data)}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin USGS snapshot transaction: %w", err)
	}
	defer tx.Rollback()
	for _, record := range encoded {
		if _, err := tx.ExecContext(ctx, `INSERT INTO atlas_observations(observation_id, observed_at, retrieved_at, record_json)
			VALUES(?,?,?,?) ON CONFLICT(observation_id) DO UPDATE SET
			observed_at=excluded.observed_at, retrieved_at=excluded.retrieved_at, record_json=excluded.record_json`,
			record.id, record.observedAt, record.retrievedAt, record.json); err != nil {
			return fmt.Errorf("upsert USGS earthquake record: %w", err)
		}
	}
	cutoff := timestamp(retrievedAt.Add(-USGSObservationRetention))
	if _, err := tx.ExecContext(ctx, `DELETE FROM atlas_observations WHERE observed_at < ?`, cutoff); err != nil {
		return fmt.Errorf("prune expired USGS earthquake records: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM atlas_observations WHERE observation_id IN (
		SELECT observation_id FROM atlas_observations ORDER BY observed_at DESC, observation_id ASC LIMIT -1 OFFSET ?
	)`, MaxStoredUSGSObservations); err != nil {
		return fmt.Errorf("cap retained USGS earthquake records: %w", err)
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM atlas_observations`).Scan(&count); err != nil {
		return fmt.Errorf("count retained USGS earthquake records: %w", err)
	}
	checked := timestamp(retrievedAt)
	generated := ""
	if !generatedAt.IsZero() {
		generated = timestamp(generatedAt)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO atlas_usgs_state(source_id,last_checked_at,last_success_at,availability,record_count,feed_generated_at,freshness)
		VALUES(?,?,?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET last_checked_at=excluded.last_checked_at,
		last_success_at=excluded.last_success_at, availability='online', record_count=excluded.record_count,
		feed_generated_at=excluded.feed_generated_at, freshness=excluded.freshness`,
		USGSEarthquakeSourceID, checked, checked, "online", count, generated, freshness); err != nil {
		return fmt.Errorf("record successful USGS snapshot state: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit USGS earthquake snapshot: %w", err)
	}
	return nil
}

// RecordUSGSEarthquakeFailure changes source availability only. It preserves
// the last successful timestamp and all observations for offline use.
func (s *Store) RecordUSGSEarthquakeFailure(ctx context.Context, checkedAt time.Time) error {
	if checkedAt.IsZero() {
		return errors.New("USGS failure check time is required")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO atlas_usgs_state(source_id,last_checked_at,last_success_at,availability,record_count)
		VALUES(?,?,?,'offline',0) ON CONFLICT(source_id) DO UPDATE SET
		last_checked_at=excluded.last_checked_at, availability='offline'`,
		USGSEarthquakeSourceID, timestamp(checkedAt), "")
	if err != nil {
		return fmt.Errorf("record USGS source failure status: %w", err)
	}
	return nil
}

// LoadUSGSEarthquakeSnapshot returns a bounded deterministic list. A missing
// source state is represented by a zero state so first-run callers can return
// a normal service-unavailable response without treating it as DB corruption.
func (s *Store) LoadUSGSEarthquakeSnapshot(ctx context.Context, limit int) ([]evidence.Observation, AtlasSourceState, error) {
	if limit < 1 || limit > MaxUSGSObservationBatch {
		return nil, AtlasSourceState{}, errors.New("USGS earthquake read limit must be between 1 and 5000")
	}
	var state AtlasSourceState
	var lastChecked, lastSuccess, generated string
	err := s.db.QueryRowContext(ctx, `SELECT source_id,last_checked_at,last_success_at,availability,record_count,feed_generated_at,freshness
		FROM atlas_usgs_state WHERE source_id=?`, USGSEarthquakeSourceID).Scan(
		&state.SourceID, &lastChecked, &lastSuccess, &state.Availability, &state.RecordCount, &generated, &state.Freshness)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, AtlasSourceState{}, fmt.Errorf("read USGS earthquake source state: %w", err)
	}
	if err == nil {
		state.LastChecked, err = time.Parse(time.RFC3339Nano, lastChecked)
		if err != nil {
			return nil, AtlasSourceState{}, errors.New("stored USGS source check time is invalid")
		}
		if lastSuccess != "" {
			state.LastSuccess, err = time.Parse(time.RFC3339Nano, lastSuccess)
			if err != nil {
				return nil, AtlasSourceState{}, errors.New("stored USGS last-success time is invalid")
			}
		}
		if generated != "" {
			parsed, parseErr := time.Parse(time.RFC3339Nano, generated)
			if parseErr != nil {
				return nil, AtlasSourceState{}, errors.New("stored USGS feed-generation time is invalid")
			}
			state.FeedGeneratedAt = &parsed
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT record_json FROM atlas_observations ORDER BY observed_at DESC, observation_id ASC LIMIT ?`, limit)
	if err != nil {
		return nil, AtlasSourceState{}, fmt.Errorf("read cached USGS earthquake records: %w", err)
	}
	defer rows.Close()
	observations := make([]evidence.Observation, 0)
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, AtlasSourceState{}, fmt.Errorf("read cached USGS earthquake row: %w", err)
		}
		observation, err := evidence.Decode([]byte(data))
		if err != nil || validateUSGSObservation(observation, observation.RetrievedAt) != nil {
			return nil, AtlasSourceState{}, errors.New("cached USGS earthquake record failed validation")
		}
		observations = append(observations, observation)
	}
	if err := rows.Err(); err != nil {
		return nil, AtlasSourceState{}, fmt.Errorf("iterate cached USGS earthquake records: %w", err)
	}
	return observations, state, nil
}

func validateUSGSObservation(record evidence.Observation, retrievedAt time.Time) error {
	if err := record.Validate(); err != nil {
		return err
	}
	idSuffix := strings.TrimPrefix(record.ID, "usgs:earthquake:")
	subjectSuffix := strings.TrimPrefix(record.Subject.ID, "usgs:")
	if record.SchemaVersion != evidence.SchemaVersion || record.Source.ID != USGSEarthquakeSourceID ||
		idSuffix == record.ID || subjectSuffix == record.Subject.ID || idSuffix != subjectSuffix ||
		record.Subject.Kind != "natural-hazard" || record.RetrievedAt.After(retrievedAt) || retrievedAt.Sub(record.RetrievedAt) > 10*time.Minute {
		return errors.New("record identity, schema, source, or retrieval time is invalid")
	}
	return nil
}
