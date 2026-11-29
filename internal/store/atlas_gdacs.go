package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"homeos/internal/atlas/evidence"
)

const (
	GDACSSourceID              = "gdacs-global-disasters"
	MaxStoredGDACSObservations = 500
	gdacsTermsURL              = "https://www.gdacs.org/Documents/2025/GDACS_Terms_of_use_Oct_25.pdf"
	gdacsFeedURL               = "https://www.gdacs.org/xml/rss.xml"
	gdacsAttributionURL        = "https://www.gdacs.org/"
	gdacsSourceName            = "Global Disaster Awareness and Coordination System (GDACS)"
	gdacsRequiredCitation      = "Global Disaster Awareness and Coordination System (GDACS)"
	gdacsLicense               = "GDACS terms of use"
)

var gdacsObservationIDPattern = regexp.MustCompile(`^gdacs:disaster:(EQ|TC|FL|VO|DR|WF)[0-9]{1,12}$`)

type AtlasGDACSDisasterSourceState struct {
	SourceID      string     `json:"sourceId"`
	LastCheckedAt time.Time  `json:"lastCheckedAt,omitempty"`
	LastSuccessAt time.Time  `json:"lastSuccessAt,omitempty"`
	RetryAfterAt  *time.Time `json:"retryAfterAt,omitempty"`
	Availability  string     `json:"availability"`
	Freshness     string     `json:"freshness"`
	RecordCount   int        `json:"recordCount"`
}

// SaveGDACSDisasterSnapshot atomically replaces the last complete, bounded
// normalized snapshot. Raw provider XML is never stored.
func (s *Store) SaveGDACSDisasterSnapshot(ctx context.Context, checkedAt time.Time, observations []evidence.Observation) error {
	if checkedAt.IsZero() || len(observations) > MaxStoredGDACSObservations {
		return errors.New("GDACS snapshot check time or record count is invalid")
	}
	type row struct{ id, observedAt, retrievedAt, data string }
	encoded := make([]row, len(observations))
	seen := make(map[string]struct{}, len(observations))
	for index, observation := range observations {
		if err := validateGDACSDisasterObservation(observation, checkedAt); err != nil {
			return fmt.Errorf("validate GDACS observation %d: %w", index, err)
		}
		if _, exists := seen[observation.ID]; exists {
			return errors.New("GDACS snapshot contains duplicate observations")
		}
		seen[observation.ID] = struct{}{}
		data, err := json.Marshal(observation)
		if err != nil || len(data) == 0 || len(data) > evidence.MaxJSONBytes {
			return errors.New("GDACS evidence record is invalid or too large")
		}
		encoded[index] = row{id: observation.ID, observedAt: timestamp(observation.ObservedFrom),
			retrievedAt: timestamp(observation.RetrievedAt), data: string(data)}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin GDACS snapshot transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM atlas_gdacs_disaster_observations`); err != nil {
		return fmt.Errorf("replace prior GDACS snapshot: %w", err)
	}
	for _, record := range encoded {
		if _, err := tx.ExecContext(ctx, `INSERT INTO atlas_gdacs_disaster_observations(observation_id,observed_at,retrieved_at,record_json) VALUES(?,?,?,?)`,
			record.id, record.observedAt, record.retrievedAt, record.data); err != nil {
			return fmt.Errorf("write GDACS observation: %w", err)
		}
	}
	freshness := "current"
	for _, observation := range observations {
		if observation.Status.Freshness != "current" {
			freshness = "stale"
			break
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO atlas_gdacs_disaster_state(source_id,last_checked_at,last_success_at,retry_after_at,availability,freshness,record_count)
		VALUES(?,?,?,'','online',?,?) ON CONFLICT(source_id) DO UPDATE SET last_checked_at=excluded.last_checked_at,
		last_success_at=excluded.last_success_at,retry_after_at='',availability='online',freshness=excluded.freshness,record_count=excluded.record_count`,
		GDACSSourceID, timestamp(checkedAt), timestamp(checkedAt), freshness, len(encoded)); err != nil {
		return fmt.Errorf("record successful GDACS snapshot state: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit GDACS snapshot: %w", err)
	}
	return nil
}

// RecordGDACSDisasterFailure keeps the last complete data and marks only the
// source state offline until the next scheduled attempt.
func (s *Store) RecordGDACSDisasterFailure(ctx context.Context, checkedAt, retryAfter time.Time) error {
	if checkedAt.IsZero() || !retryAfter.IsZero() && (retryAfter.Before(checkedAt) || retryAfter.After(checkedAt.Add(24*time.Hour))) {
		return errors.New("GDACS failure check or retry time is invalid")
	}
	retry := ""
	if !retryAfter.IsZero() {
		retry = timestamp(retryAfter)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO atlas_gdacs_disaster_state(source_id,last_checked_at,last_success_at,retry_after_at,availability,freshness,record_count)
		VALUES(?,?,'',?,'offline','unknown',0) ON CONFLICT(source_id) DO UPDATE SET
		last_checked_at=excluded.last_checked_at,retry_after_at=excluded.retry_after_at,availability='offline'`,
		GDACSSourceID, timestamp(checkedAt), retry)
	if err != nil {
		return fmt.Errorf("record GDACS refresh failure: %w", err)
	}
	return nil
}

func (s *Store) LoadGDACSDisasterSnapshot(ctx context.Context) ([]evidence.Observation, AtlasGDACSDisasterSourceState, error) {
	state := AtlasGDACSDisasterSourceState{SourceID: GDACSSourceID, Availability: "offline", Freshness: "unknown"}
	var checkedAt, successAt, retryAt string
	err := s.db.QueryRowContext(ctx, `SELECT source_id,last_checked_at,last_success_at,retry_after_at,availability,freshness,record_count
		FROM atlas_gdacs_disaster_state WHERE source_id=?`, GDACSSourceID).Scan(&state.SourceID, &checkedAt, &successAt, &retryAt,
		&state.Availability, &state.Freshness, &state.RecordCount)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, AtlasGDACSDisasterSourceState{}, fmt.Errorf("read GDACS source state: %w", err)
	}
	if err == nil {
		state.LastCheckedAt, err = time.Parse(time.RFC3339Nano, checkedAt)
		if err != nil {
			return nil, AtlasGDACSDisasterSourceState{}, errors.New("stored GDACS check timestamp is invalid")
		}
		if successAt != "" {
			state.LastSuccessAt, err = time.Parse(time.RFC3339Nano, successAt)
			if err != nil {
				return nil, AtlasGDACSDisasterSourceState{}, errors.New("stored GDACS success timestamp is invalid")
			}
		}
		if retryAt != "" {
			retry, parseErr := time.Parse(time.RFC3339Nano, retryAt)
			if parseErr != nil {
				return nil, AtlasGDACSDisasterSourceState{}, errors.New("stored GDACS retry timestamp is invalid")
			}
			state.RetryAfterAt = &retry
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT observation_id,observed_at,retrieved_at,record_json FROM atlas_gdacs_disaster_observations ORDER BY observed_at DESC,observation_id LIMIT ?`, MaxStoredGDACSObservations)
	if err != nil {
		return nil, AtlasGDACSDisasterSourceState{}, fmt.Errorf("read GDACS cache: %w", err)
	}
	defer rows.Close()
	observations := make([]evidence.Observation, 0)
	for rows.Next() {
		var rowID, observedAt, retrievedAt, data string
		if err := rows.Scan(&rowID, &observedAt, &retrievedAt, &data); err != nil {
			return nil, AtlasGDACSDisasterSourceState{}, fmt.Errorf("read GDACS cache row: %w", err)
		}
		observation, err := evidence.Decode([]byte(data))
		if err != nil || state.LastSuccessAt.IsZero() || validateGDACSDisasterObservation(observation, state.LastSuccessAt) != nil ||
			observation.ID != rowID || timestamp(observation.ObservedFrom) != observedAt || timestamp(observation.RetrievedAt) != retrievedAt {
			return nil, AtlasGDACSDisasterSourceState{}, errors.New("cached GDACS evidence failed validation")
		}
		observations = append(observations, observation)
	}
	if err := rows.Err(); err != nil {
		return nil, AtlasGDACSDisasterSourceState{}, fmt.Errorf("iterate GDACS cache: %w", err)
	}
	sort.Slice(observations, func(i, j int) bool {
		if observations[i].ObservedFrom.Equal(observations[j].ObservedFrom) {
			return observations[i].ID < observations[j].ID
		}
		return observations[i].ObservedFrom.After(observations[j].ObservedFrom)
	})
	if state.LastCheckedAt.IsZero() {
		if len(observations) != 0 {
			return nil, AtlasGDACSDisasterSourceState{}, errors.New("GDACS observations exist without source state")
		}
	} else if state.RecordCount != len(observations) {
		return nil, AtlasGDACSDisasterSourceState{}, errors.New("GDACS source record count does not match its cache")
	}
	return observations, state, nil
}

func validateGDACSDisasterObservation(observation evidence.Observation, checkedAt time.Time) error {
	if err := observation.Validate(); err != nil {
		return err
	}
	source := observation.Source
	if observation.SchemaVersion != evidence.SchemaVersion || source.ID != GDACSSourceID || source.Name != gdacsSourceName ||
		source.URL != gdacsFeedURL || source.AttributionURL != gdacsAttributionURL || source.TermsURL != gdacsTermsURL ||
		source.License != gdacsLicense || source.RequiredCitation != gdacsRequiredCitation || source.ProductID != "global-disaster-rss" ||
		observation.Subject.Kind != "natural-hazard" || observation.Subject.ID != observation.ID || !gdacsObservationIDPattern.MatchString(observation.ID) ||
		observation.Location == nil || observation.RetrievedAt.After(checkedAt.Add(30*time.Second)) || observation.RetrievedAt.Before(checkedAt.Add(-30*time.Second)) ||
		observation.ObservedFrom.After(checkedAt.Add(365*24*time.Hour)) || observation.ObservedTo.After(checkedAt.Add(365*24*time.Hour)) ||
		strings.TrimSpace(source.RequiredDisclaimer) == "" || strings.TrimSpace(observation.Uncertainty.Note) == "" {
		return errors.New("GDACS evidence identity, source, disclaimer, uncertainty, or timestamps are invalid")
	}
	return nil
}
