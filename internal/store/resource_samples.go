package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	ResourceSampleMaxPayloadBytes = 64 << 10
	ResourceSampleMaxRows         = 100_000
	ResourceSampleRetention       = 7 * 24 * time.Hour
	ResourceSampleMaxQueryRows    = 1_000
)

type ResourceSample struct {
	Scope      string          `json:"scope"`
	AppID      string          `json:"appId,omitempty"`
	ObservedAt time.Time       `json:"observedAt"`
	Payload    json.RawMessage `json:"payload"`
}

// RecordResourceSample inserts one validated snapshot and applies retention in
// the same transaction. Duplicate timestamps are idempotent so a retried poll
// cannot create duplicate history points.
func (s *Store) RecordResourceSample(ctx context.Context, sample ResourceSample) error {
	if err := validateResourceSample(sample); err != nil {
		return err
	}
	observedAt := sample.ObservedAt.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin resource sample transaction: %w", err)
	}
	defer tx.Rollback()
	appID := sample.AppID
	if _, err := tx.ExecContext(ctx, `INSERT INTO resource_samples(scope,app_id,observed_at,payload_json)
		VALUES(?,?,?,?) ON CONFLICT(scope,app_id,observed_at) DO NOTHING`, sample.Scope, appID, resourceTimestamp(observedAt), string(sample.Payload)); err != nil {
		return fmt.Errorf("record resource sample: %w", err)
	}
	if err := pruneResourceSamples(ctx, tx, observedAt.Add(-ResourceSampleRetention)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit resource sample: %w", err)
	}
	return nil
}

// PruneResourceSamples applies age and row-count limits even when collection
// is failing, so a long outage cannot retain stale history indefinitely.
func (s *Store) PruneResourceSamples(ctx context.Context, before time.Time) error {
	if before.IsZero() {
		return errors.New("resource sample retention cutoff is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin resource history pruning transaction: %w", err)
	}
	defer tx.Rollback()
	if err := pruneResourceSamples(ctx, tx, before.UTC()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit resource history pruning: %w", err)
	}
	return nil
}

type resourceSampleExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func pruneResourceSamples(ctx context.Context, executor resourceSampleExecutor, before time.Time) error {
	if _, err := executor.ExecContext(ctx, "DELETE FROM resource_samples WHERE observed_at < ?", resourceTimestamp(before)); err != nil {
		return fmt.Errorf("prune expired resource samples: %w", err)
	}
	if _, err := executor.ExecContext(ctx, `DELETE FROM resource_samples WHERE sample_id IN (
		SELECT sample_id FROM resource_samples ORDER BY observed_at DESC,sample_id DESC LIMIT -1 OFFSET ?
	)`, ResourceSampleMaxRows); err != nil {
		return fmt.Errorf("enforce resource sample row limit: %w", err)
	}
	return nil
}

// ListResourceSamples returns the newest bounded page in chronological order.
// before is an exclusive cursor returned as the oldest point in a prior page.
func (s *Store) ListResourceSamples(ctx context.Context, scope, appID string, from, to time.Time, before *time.Time, limit int) ([]ResourceSample, bool, error) {
	if (scope != "system" && scope != "app") ||
		(scope == "system" && appID != "") ||
		(scope == "app" && !validResourceAppID(appID)) ||
		from.IsZero() || to.IsZero() || !from.Before(to) ||
		limit < 1 || limit > ResourceSampleMaxQueryRows ||
		(before != nil && (before.IsZero() || before.After(to) || !before.After(from))) {
		return nil, false, errors.New("resource sample query is invalid")
	}
	beforeValue := ""
	if before != nil {
		beforeValue = resourceTimestamp(before.UTC())
	}
	rows, err := s.db.QueryContext(ctx, `SELECT scope,app_id,observed_at,payload_json FROM resource_samples
		WHERE scope=? AND app_id=? AND observed_at>=? AND observed_at<=? AND (?='' OR observed_at<?)
		ORDER BY observed_at DESC,sample_id DESC LIMIT ?`, scope, appID, resourceTimestamp(from.UTC()), resourceTimestamp(to.UTC()), beforeValue, beforeValue, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("query resource history: %w", err)
	}
	defer rows.Close()
	samples := make([]ResourceSample, 0, limit+1)
	for rows.Next() {
		var sample ResourceSample
		var observedAt, payload string
		if err := rows.Scan(&sample.Scope, &sample.AppID, &observedAt, &payload); err != nil {
			return nil, false, fmt.Errorf("read resource history row: %w", err)
		}
		sample.ObservedAt, err = parseTimestamp(observedAt)
		if err != nil {
			return nil, false, fmt.Errorf("parse resource history timestamp: %w", err)
		}
		sample.Payload = json.RawMessage(payload)
		if err := validateResourceSample(sample); err != nil {
			return nil, false, fmt.Errorf("validate stored resource history sample: %w", err)
		}
		samples = append(samples, sample)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate resource history: %w", err)
	}
	hasMore := len(samples) > limit
	if hasMore {
		samples = samples[:limit]
	}
	for left, right := 0, len(samples)-1; left < right; left, right = left+1, right-1 {
		samples[left], samples[right] = samples[right], samples[left]
	}
	return samples, hasMore, nil
}

func resourceTimestamp(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func validateResourceSample(sample ResourceSample) error {
	trimmedPayload := bytes.TrimSpace(sample.Payload)
	if (sample.Scope != "system" && sample.Scope != "app") || sample.ObservedAt.IsZero() ||
		(sample.Scope == "system" && sample.AppID != "") ||
		(sample.Scope == "app" && !validResourceAppID(sample.AppID)) ||
		len(sample.Payload) < 2 || len(sample.Payload) > ResourceSampleMaxPayloadBytes || !json.Valid(sample.Payload) || len(trimmedPayload) == 0 || trimmedPayload[0] != '{' {
		return errors.New("resource sample is invalid")
	}
	return nil
}

func validResourceAppID(value string) bool {
	if len(value) < 1 || len(value) > 63 || value != strings.ToLower(value) {
		return false
	}
	for i, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || i > 0 && (char == '.' || char == '_' || char == '-')) {
			return false
		}
	}
	return true
}
