package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	DataRetentionPolicyRevision = "expired-metadata-v1"
	DataRetentionPreviewTTL     = 10 * time.Minute
	DataRetentionReplayGrace    = 24 * time.Hour
	MaxDataRetentionPreviews    = 128
	DataRetentionNotifications  = "notifications"
	DataRetentionResource       = "resource-samples"
	DataRetentionWorkerJobs     = "terminal-worker-jobs"
)

var (
	ErrDataRetentionInvalid   = errors.New("data retention request is invalid")
	ErrDataRetentionConflict  = errors.New("data retention idempotency conflict")
	ErrDataRetentionNotFound  = errors.New("data retention preview is unavailable")
	ErrDataRetentionExpired   = errors.New("data retention preview expired")
	ErrDataRetentionUsed      = errors.New("data retention preview was already used")
	ErrDataRetentionStale     = errors.New("data retention preview is stale")
	ErrDataRetentionForbidden = errors.New("data retention preview is unavailable")
	ErrDataRetentionCapacity  = errors.New("data retention preview capacity reached")
)

type DataRetentionClass string

type DataRetentionCount struct {
	Class         DataRetentionClass `json:"class"`
	CutoffAt      time.Time          `json:"cutoffAt"`
	ExpectedCount int                `json:"expectedCount"`
	CurrentCount  int                `json:"currentCount,omitempty"`
	DeletedCount  int                `json:"deletedCount,omitempty"`
}

type DataRetentionPreview struct {
	ID             string               `json:"previewId"`
	Classes        []DataRetentionClass `json:"classes"`
	PolicyRevision string               `json:"policyRevision"`
	Counts         []DataRetentionCount `json:"counts"`
	CreatedAt      time.Time            `json:"createdAt"`
	ExpiresAt      time.Time            `json:"expiresAt"`
	Confirmation   string               `json:"requiredConfirmation"`
}

type DataRetentionApplyResult struct {
	PreviewID string               `json:"previewId"`
	Status    string               `json:"status"`
	Counts    []DataRetentionCount `json:"counts"`
	AppliedAt *time.Time           `json:"appliedAt,omitempty"`
}

func validDataRetentionRequestKey(value string) bool {
	if len(value) < 20 || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '~' || r == '-') {
			return false
		}
	}
	return true
}

func canonicalDataRetentionClasses(classes []DataRetentionClass) ([]DataRetentionClass, error) {
	if len(classes) < 1 || len(classes) > 3 {
		return nil, ErrDataRetentionInvalid
	}
	copyOf := append([]DataRetentionClass(nil), classes...)
	sort.Slice(copyOf, func(i, j int) bool { return copyOf[i] < copyOf[j] })
	for i, class := range copyOf {
		if i > 0 && class == copyOf[i-1] {
			return nil, ErrDataRetentionInvalid
		}
		switch class {
		case DataRetentionNotifications, DataRetentionResource, DataRetentionWorkerJobs:
		default:
			return nil, ErrDataRetentionInvalid
		}
	}
	return copyOf, nil
}

func dataRetentionCutoff(class DataRetentionClass, now time.Time) (time.Time, bool) {
	switch class {
	case DataRetentionNotifications:
		return now.Add(-90 * 24 * time.Hour), true
	case DataRetentionResource:
		return now.Add(-ResourceSampleRetention), true
	case DataRetentionWorkerJobs:
		return now.Add(-30 * 24 * time.Hour), true
	default:
		return time.Time{}, false
	}
}

func newDataRetentionPreviewID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", errors.New("data retention preview ID could not be generated")
	}
	return hex.EncodeToString(raw[:]), nil
}

func dataRetentionConfirmation(previewID string) string {
	return "DELETE EXPIRED DATA " + previewID
}

func dataRetentionRequestHash(previewID, confirmation string) string {
	digest := sha256.Sum256([]byte(previewID + "\x00" + confirmation))
	return hex.EncodeToString(digest[:])
}

// CreateDataRetentionPreview creates a ten-minute preview of fixed, already
// expired metadata classes. Repeating a subject-scoped request key with the
// same selection returns the original preview; a changed selection conflicts.
func (s *Store) CreateDataRetentionPreview(ctx context.Context, subject, deviceID, requestKey string,
	classes []DataRetentionClass, now time.Time, event AuditEvent) (DataRetentionPreview, error) {
	canonical, err := canonicalDataRetentionClasses(classes)
	if err != nil || !validWorkerOwner(subject) || !validRecoveryDeviceID(deviceID) || !validDataRetentionRequestKey(requestKey) || now.IsZero() {
		return DataRetentionPreview{}, ErrDataRetentionInvalid
	}
	selectionJSON, err := json.Marshal(canonical)
	if err != nil {
		return DataRetentionPreview{}, ErrDataRetentionInvalid
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DataRetentionPreview{}, errors.New("data retention preview transaction could not start")
	}
	defer tx.Rollback()

	var existingID, existingDevice, existingSelection string
	err = tx.QueryRowContext(ctx, `SELECT preview_id,device_id,selection_json FROM data_retention_previews
		WHERE owner_subject=? AND create_request_key=?`, subject, requestKey).Scan(&existingID, &existingDevice, &existingSelection)
	if err == nil {
		if existingDevice != deviceID || existingSelection != string(selectionJSON) {
			return DataRetentionPreview{}, ErrDataRetentionConflict
		}
		preview, scanErr := scanDataRetentionPreview(tx.QueryRowContext(ctx, `SELECT preview_id,selection_json,policy_revision,snapshot_json,created_at,expires_at
			FROM data_retention_previews WHERE preview_id=? AND owner_subject=?`, existingID, subject))
		if scanErr != nil {
			return DataRetentionPreview{}, errors.New("data retention preview could not be read")
		}
		if err := tx.Commit(); err != nil {
			return DataRetentionPreview{}, errors.New("data retention preview replay could not commit")
		}
		return preview, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return DataRetentionPreview{}, errors.New("data retention idempotency key could not be checked")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM data_retention_previews WHERE owner_subject=? AND expires_at<?`,
		subject, timestamp(now.Add(-DataRetentionReplayGrace))); err != nil {
		return DataRetentionPreview{}, errors.New("expired data retention previews could not be pruned")
	}
	var retainedPreviews int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM data_retention_previews WHERE owner_subject=?`, subject).Scan(&retainedPreviews); err != nil {
		return DataRetentionPreview{}, errors.New("data retention preview capacity could not be checked")
	}
	if retainedPreviews >= MaxDataRetentionPreviews {
		return DataRetentionPreview{}, ErrDataRetentionCapacity
	}

	previewID, err := newDataRetentionPreviewID()
	if err != nil {
		return DataRetentionPreview{}, err
	}
	counts := make([]DataRetentionCount, 0, len(canonical))
	for _, class := range canonical {
		cutoff, _ := dataRetentionCutoff(class, now)
		count, countErr := countDataRetentionRows(ctx, tx, class, cutoff)
		if countErr != nil {
			return DataRetentionPreview{}, errors.New("expired data could not be counted")
		}
		counts = append(counts, DataRetentionCount{Class: class, CutoffAt: cutoff, ExpectedCount: count})
	}
	snapshotJSON, err := json.Marshal(counts)
	if err != nil {
		return DataRetentionPreview{}, errors.New("data retention counts could not be stored")
	}
	created := now
	expires := now.Add(DataRetentionPreviewTTL)
	event.Action, event.Target, event.Result = "data.retention.preview", previewID, "success"
	if !validDataRetentionAudit(event, subject, deviceID) {
		return DataRetentionPreview{}, ErrDataRetentionInvalid
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO data_retention_previews(preview_id,owner_subject,device_id,create_request_key,
		selection_json,policy_revision,snapshot_json,created_at,expires_at)
		VALUES(?,?,?,?,?,?,?,?,?)`, previewID, subject, deviceID, requestKey, string(selectionJSON), DataRetentionPolicyRevision,
		string(snapshotJSON), timestamp(created), timestamp(expires)); err != nil {
		return DataRetentionPreview{}, errors.New("data retention preview could not be saved")
	}
	if err := insertDataRetentionAudit(ctx, tx, event, created); err != nil {
		return DataRetentionPreview{}, errors.New("data retention preview audit could not be saved")
	}
	if err := tx.Commit(); err != nil {
		return DataRetentionPreview{}, errors.New("data retention preview could not commit")
	}
	return DataRetentionPreview{ID: previewID, Classes: canonical, PolicyRevision: DataRetentionPolicyRevision, Counts: counts,
		CreatedAt: created, ExpiresAt: expires, Confirmation: dataRetentionConfirmation(previewID)}, nil
}

// ApplyDataRetentionPreview deletes only fixed expired metadata rows. All
// deletes, one-use consumption, stored replay result, and audit are atomic.
func (s *Store) ApplyDataRetentionPreview(ctx context.Context, subject, deviceID, requestKey, previewID, confirmation string,
	now time.Time, event AuditEvent) (DataRetentionApplyResult, error) {
	if !validWorkerOwner(subject) || !validRecoveryDeviceID(deviceID) || !validDataRetentionRequestKey(requestKey) ||
		!validDataRetentionPreviewID(previewID) || subtle.ConstantTimeCompare([]byte(confirmation), []byte(dataRetentionConfirmation(previewID))) != 1 || now.IsZero() {
		return DataRetentionApplyResult{}, ErrDataRetentionInvalid
	}
	now = now.UTC()
	requestHash := dataRetentionRequestHash(previewID, confirmation)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DataRetentionApplyResult{}, errors.New("data retention apply transaction could not start")
	}
	defer tx.Rollback()

	var priorID, priorDevice, priorHash, priorResult string
	err = tx.QueryRowContext(ctx, `SELECT preview_id,device_id,apply_request_hash,apply_result_json FROM data_retention_previews
		WHERE owner_subject=? AND apply_request_key=?`, subject, requestKey).Scan(&priorID, &priorDevice, &priorHash, &priorResult)
	if err == nil {
		if priorID != previewID || priorDevice != deviceID || !equalDataRetentionHashes(priorHash, requestHash) {
			return DataRetentionApplyResult{}, ErrDataRetentionConflict
		}
		var replay DataRetentionApplyResult
		if json.Unmarshal([]byte(priorResult), &replay) != nil || replay.PreviewID != previewID || replay.Status != "applied" && replay.Status != "stale" {
			return DataRetentionApplyResult{}, errors.New("data retention apply result is invalid")
		}
		if err := tx.Commit(); err != nil {
			return DataRetentionApplyResult{}, errors.New("data retention replay could not commit")
		}
		if replay.Status == "stale" {
			return replay, ErrDataRetentionStale
		}
		return replay, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return DataRetentionApplyResult{}, errors.New("data retention apply key could not be checked")
	}

	var storedDevice, selectionJSON, policyRevision, snapshotJSON, expiresAt, consumedAt string
	err = tx.QueryRowContext(ctx, `SELECT device_id,selection_json,policy_revision,snapshot_json,expires_at,consumed_at
		FROM data_retention_previews WHERE preview_id=? AND owner_subject=?`, previewID, subject).
		Scan(&storedDevice, &selectionJSON, &policyRevision, &snapshotJSON, &expiresAt, &consumedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DataRetentionApplyResult{}, ErrDataRetentionNotFound
	}
	if err != nil || storedDevice != deviceID || policyRevision != DataRetentionPolicyRevision {
		return DataRetentionApplyResult{}, ErrDataRetentionNotFound
	}
	if consumedAt != "" {
		return DataRetentionApplyResult{}, ErrDataRetentionUsed
	}
	expires, err := parseTimestamp(expiresAt)
	if err != nil {
		return DataRetentionApplyResult{}, errors.New("data retention preview expiry is invalid")
	}
	if !now.Before(expires) {
		return DataRetentionApplyResult{}, ErrDataRetentionExpired
	}
	var classes []DataRetentionClass
	if json.Unmarshal([]byte(selectionJSON), &classes) != nil {
		return DataRetentionApplyResult{}, errors.New("data retention selection is invalid")
	}
	canonical, err := canonicalDataRetentionClasses(classes)
	if err != nil || !sameRetentionClasses(canonical, classes) {
		return DataRetentionApplyResult{}, errors.New("data retention selection is invalid")
	}
	var expected []DataRetentionCount
	if json.Unmarshal([]byte(snapshotJSON), &expected) != nil || len(expected) != len(classes) {
		return DataRetentionApplyResult{}, errors.New("data retention count snapshot is invalid")
	}
	for i := range expected {
		if expected[i].Class != classes[i] || expected[i].CutoffAt.IsZero() || expected[i].ExpectedCount < 0 {
			return DataRetentionApplyResult{}, errors.New("data retention count snapshot is invalid")
		}
	}

	// Claim the one-use preview and acquire SQLite's write lock before the
	// count/recheck/delete sequence. A concurrent caller must observe the
	// committed claim or proceed after this transaction rolls back.
	claim, err := tx.ExecContext(ctx, `UPDATE data_retention_previews SET apply_request_key=?,apply_request_hash=?,apply_result_json='{"status":"applying"}'
		WHERE preview_id=? AND owner_subject=? AND consumed_at='' AND expires_at>?`, requestKey, requestHash, previewID, subject, timestamp(now))
	if err != nil {
		return DataRetentionApplyResult{}, errors.New("data retention preview could not be claimed")
	}
	claimed, err := claim.RowsAffected()
	if err != nil || claimed != 1 {
		return DataRetentionApplyResult{}, ErrDataRetentionUsed
	}

	stale := false
	for i := range expected {
		current, countErr := countDataRetentionRows(ctx, tx, expected[i].Class, expected[i].CutoffAt)
		if countErr != nil {
			return DataRetentionApplyResult{}, errors.New("expired data could not be rechecked")
		}
		expected[i].CurrentCount = current
		if current != expected[i].ExpectedCount {
			stale = true
		}
	}
	result := DataRetentionApplyResult{PreviewID: previewID, Counts: expected}
	if stale {
		result.Status = "stale"
		event.Action, event.Target, event.Result = "data.retention.apply", previewID, "failure"
	} else {
		result.Status = "applied"
		for i := range expected {
			deleted, deleteErr := deleteDataRetentionRows(ctx, tx, expected[i].Class, expected[i].CutoffAt)
			if deleteErr != nil || deleted != expected[i].ExpectedCount {
				return DataRetentionApplyResult{}, errors.New("expired data could not be deleted atomically")
			}
			expected[i].DeletedCount = deleted
		}
		result.Counts = expected
		result.AppliedAt = &now
		event.Action, event.Target, event.Result = "data.retention.apply", previewID, "success"
	}
	if !validDataRetentionAudit(event, subject, deviceID) {
		return DataRetentionApplyResult{}, ErrDataRetentionInvalid
	}
	resultJSON, marshalErr := json.Marshal(result)
	if marshalErr != nil || len(resultJSON) > 2048 {
		return DataRetentionApplyResult{}, errors.New("data retention result could not be stored")
	}
	consumedAt = timestamp(now)
	appliedAt := ""
	if result.Status == "applied" {
		appliedAt = consumedAt
	}
	_, updateErr := tx.ExecContext(ctx, `UPDATE data_retention_previews SET consumed_at=?,applied_at=?,apply_result_json=?
		WHERE preview_id=? AND owner_subject=?`, consumedAt, appliedAt, string(resultJSON), previewID, subject)
	if updateErr != nil {
		return DataRetentionApplyResult{}, errors.New("data retention preview state could not be committed")
	}
	if err := insertDataRetentionAudit(ctx, tx, event, now); err != nil {
		return DataRetentionApplyResult{}, errors.New("data retention apply audit could not be saved")
	}
	if err := tx.Commit(); err != nil {
		return DataRetentionApplyResult{}, errors.New("data retention apply could not commit")
	}
	if stale {
		return result, ErrDataRetentionStale
	}
	return result, nil
}

type dataRetentionQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func countDataRetentionRows(ctx context.Context, queryer dataRetentionQueryer, class DataRetentionClass, cutoff time.Time) (int, error) {
	var count int
	var query string
	switch class {
	case DataRetentionNotifications:
		query = `SELECT COUNT(*) FROM notifications WHERE created_at<?`
	case DataRetentionResource:
		query = `SELECT COUNT(*) FROM resource_samples WHERE observed_at<?`
	case DataRetentionWorkerJobs:
		query = `SELECT COUNT(*) FROM worker_jobs WHERE state IN ('succeeded','failed','cancelled') AND updated_at<?`
	default:
		return 0, ErrDataRetentionInvalid
	}
	if err := queryer.QueryRowContext(ctx, query, timestamp(cutoff.UTC())).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func deleteDataRetentionRows(ctx context.Context, tx *sql.Tx, class DataRetentionClass, cutoff time.Time) (int, error) {
	var query string
	switch class {
	case DataRetentionNotifications:
		query = `DELETE FROM notifications WHERE created_at<?`
	case DataRetentionResource:
		query = `DELETE FROM resource_samples WHERE observed_at<?`
	case DataRetentionWorkerJobs:
		query = `DELETE FROM worker_jobs WHERE state IN ('succeeded','failed','cancelled') AND updated_at<?`
	default:
		return 0, ErrDataRetentionInvalid
	}
	result, err := tx.ExecContext(ctx, query, timestamp(cutoff.UTC()))
	if err != nil {
		return 0, err
	}
	deleted, err := result.RowsAffected()
	return int(deleted), err
}

func scanDataRetentionPreview(row *sql.Row) (DataRetentionPreview, error) {
	var preview DataRetentionPreview
	var selectionJSON, snapshotJSON, createdAt, expiresAt string
	if err := row.Scan(&preview.ID, &selectionJSON, &preview.PolicyRevision, &snapshotJSON, &createdAt, &expiresAt); err != nil {
		return DataRetentionPreview{}, err
	}
	if err := json.Unmarshal([]byte(selectionJSON), &preview.Classes); err != nil {
		return DataRetentionPreview{}, err
	}
	if err := json.Unmarshal([]byte(snapshotJSON), &preview.Counts); err != nil {
		return DataRetentionPreview{}, err
	}
	var err error
	if preview.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return DataRetentionPreview{}, err
	}
	if preview.ExpiresAt, err = parseTimestamp(expiresAt); err != nil {
		return DataRetentionPreview{}, err
	}
	preview.Confirmation = dataRetentionConfirmation(preview.ID)
	return preview, nil
}

func validDataRetentionPreviewID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, r := range value {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func sameRetentionClasses(left, right []DataRetentionClass) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func equalDataRetentionHashes(left, right string) bool {
	leftBytes, leftErr := hex.DecodeString(left)
	rightBytes, rightErr := hex.DecodeString(right)
	return leftErr == nil && rightErr == nil && len(leftBytes) == sha256.Size && len(rightBytes) == sha256.Size &&
		subtle.ConstantTimeCompare(leftBytes, rightBytes) == 1
}

func validDataRetentionAudit(event AuditEvent, subject, deviceID string) bool {
	if strings.TrimSpace(event.RequestID) == "" || len(event.RequestID) > 128 || event.ActorSubject != subject || event.DeviceID != deviceID ||
		!validDataRetentionPreviewID(event.Target) {
		return false
	}
	switch event.Action {
	case "data.retention.preview":
		return event.Result == "success"
	case "data.retention.apply":
		return event.Result == "success" || event.Result == "failure"
	default:
		return false
	}
}

func insertDataRetentionAudit(ctx context.Context, tx *sql.Tx, event AuditEvent, now time.Time) error {
	if strings.TrimSpace(event.RequestID) == "" || strings.TrimSpace(event.ActorSubject) == "" ||
		strings.TrimSpace(event.Action) == "" || strings.TrimSpace(event.Target) == "" ||
		(event.Result != "success" && event.Result != "failure") {
		return ErrDataRetentionInvalid
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at)
		VALUES(?,?,?,?,?,?,?)`, event.RequestID, event.ActorSubject, event.DeviceID, event.Action, event.Target, event.Result,
		timestamp(now.UTC())); err != nil {
		return fmt.Errorf("insert data retention audit: %w", err)
	}
	return nil
}
