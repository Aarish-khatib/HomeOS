package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"homeos/internal/manifest"
)

var updateSourceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

var appUpdateTransitions = map[string]map[string]bool{
	"prepared":             {"snapshotted": true, "needs-reconciliation": true},
	"snapshotted":          {"applying": true, "rolling-back": true, "needs-reconciliation": true},
	"applying":             {"verifying": true, "rolling-back": true, "needs-reconciliation": true},
	"verifying":            {"committing": true, "rolling-back": true, "needs-reconciliation": true},
	"committing":           {"committed": true, "needs-reconciliation": true},
	"rolling-back":         {"rolled-back": true, "needs-reconciliation": true},
	"needs-reconciliation": {"rolling-back": true, "committing": true},
}

type updateQueryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func ensureNoActiveAppUpdate(ctx context.Context, query updateQueryRower, appID string) error {
	var transactionID string
	err := query.QueryRowContext(ctx, `SELECT update_id FROM app_update_transactions
		WHERE app_id=? AND phase NOT IN ('rolled-back','committed') LIMIT 1`, appID).Scan(&transactionID)
	if err == nil {
		return fmt.Errorf("app %q is reserved by update transaction %q", appID, transactionID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return fmt.Errorf("check active app update claim: %w", err)
}

// AppUpdateTransaction binds an app update to exact signed catalog and backup artifacts.
type AppUpdateTransaction struct {
	ID              string          `json:"updateId"`
	AppID           string          `json:"appId"`
	OldVersion      string          `json:"oldVersion"`
	OldDigest       string          `json:"oldDigest"`
	OldManifest     json.RawMessage `json:"oldManifest"`
	NewVersion      string          `json:"newVersion"`
	NewDigest       string          `json:"newDigest"`
	NewManifest     json.RawMessage `json:"newManifest"`
	SourceID        string          `json:"sourceId"`
	IndexGeneration uint64          `json:"indexGeneration"`
	IndexDigest     string          `json:"indexDigest"`
	PackageDigest   string          `json:"packageDigest"`
	BackupPath      string          `json:"backupPath"`
	BackupDigest    string          `json:"backupDigest"`
	Phase           string          `json:"phase"`
	LastError       string          `json:"lastError,omitempty"`
	CreatedAt       time.Time       `json:"createdAt"`
	UpdatedAt       time.Time       `json:"updatedAt"`
}

// CreateAppUpdateTransaction reserves the app and validates the exact installed state before runtime work.
func (s *Store) CreateAppUpdateTransaction(ctx context.Context, transaction AppUpdateTransaction) error {
	if err := validateAppUpdateTransaction(transaction); err != nil {
		return err
	}
	oldManifest, err := manifest.Parse(transaction.OldManifest)
	if err != nil {
		return fmt.Errorf("parse old update manifest: %w", err)
	}
	newManifest, err := manifest.Parse(transaction.NewManifest)
	if err != nil {
		return fmt.Errorf("parse new update manifest: %w", err)
	}
	oldDigest, err := oldManifest.Digest()
	if err != nil || oldDigest != transaction.OldDigest || oldManifest.AppID != transaction.AppID || oldManifest.Version != transaction.OldVersion {
		return errors.New("old update manifest identity or digest is invalid")
	}
	newDigest, err := newManifest.Digest()
	if err != nil || newDigest != transaction.NewDigest || newManifest.AppID != transaction.AppID || newManifest.Version != transaction.NewVersion ||
		newManifest.Publisher != oldManifest.Publisher || newManifest.Source != oldManifest.Source || newManifest.Version == oldManifest.Version {
		return errors.New("new update manifest identity or digest is invalid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin app update claim: %w", err)
	}
	defer tx.Rollback()
	var installedDigest, installedVersion, state, installedManifest string
	if err := tx.QueryRowContext(ctx, "SELECT digest,version,state,manifest_json FROM apps WHERE app_id=?", transaction.AppID).
		Scan(&installedDigest, &installedVersion, &state, &installedManifest); err != nil {
		return fmt.Errorf("read installed app before update: %w", err)
	}
	if installedDigest != transaction.OldDigest || installedVersion != transaction.OldVersion || state != "stopped" || installedManifest != string(transaction.OldManifest) {
		return errors.New("installed app does not match the stopped old version recorded for update")
	}
	var planID string
	err = tx.QueryRowContext(ctx, "SELECT plan_id FROM catalog_install_app_claims WHERE app_id=?", transaction.AppID).Scan(&planID)
	if err == nil {
		return fmt.Errorf("app is reserved by catalog install plan %q", planID)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check app install-plan claim before update: %w", err)
	}
	var activeJobs int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM lifecycle_jobs WHERE app_id=?
		AND state NOT IN ('succeeded','failed','rolled-back','cancelled')`, transaction.AppID).Scan(&activeJobs); err != nil {
		return fmt.Errorf("check app lifecycle work before update: %w", err)
	}
	if activeJobs != 0 {
		return errors.New("app has queued, running, or unreconciled lifecycle work")
	}
	var acceptedGeneration uint64
	var acceptedIndexDigest string
	if err := tx.QueryRowContext(ctx, "SELECT generation,index_digest FROM catalog_source_state WHERE source_id=?", transaction.SourceID).
		Scan(&acceptedGeneration, &acceptedIndexDigest); err != nil {
		return fmt.Errorf("read accepted update catalog: %w", err)
	}
	if acceptedGeneration != transaction.IndexGeneration || acceptedIndexDigest != transaction.IndexDigest {
		return errors.New("app update does not reference the currently accepted catalog index")
	}
	if err := validatePreservedVolumeExports(ctx, tx, transaction.AppID, newManifest); err != nil {
		return err
	}
	now := time.Now().UTC()
	_, err = tx.ExecContext(ctx, `INSERT INTO app_update_transactions
		(update_id,app_id,old_version,old_digest,old_manifest_json,new_version,new_digest,new_manifest_json,
		source_id,index_generation,index_digest,package_digest,backup_path,backup_digest,phase,last_error,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		transaction.ID, transaction.AppID, transaction.OldVersion, transaction.OldDigest, string(transaction.OldManifest),
		transaction.NewVersion, transaction.NewDigest, string(transaction.NewManifest), transaction.SourceID,
		transaction.IndexGeneration, transaction.IndexDigest, transaction.PackageDigest, transaction.BackupPath,
		transaction.BackupDigest, "prepared", "", timestamp(now), timestamp(now))
	if err != nil {
		return fmt.Errorf("reserve app update: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)",
		transaction.AppID, "update-prepared", "Verified update transaction prepared", timestamp(now)); err != nil {
		return fmt.Errorf("record app update preparation: %w", err)
	}
	return tx.Commit()
}

func (s *Store) GetAppUpdateTransaction(ctx context.Context, transactionID string) (AppUpdateTransaction, error) {
	return scanAppUpdate(s.db.QueryRowContext(ctx, `SELECT update_id,app_id,old_version,old_digest,old_manifest_json,
		new_version,new_digest,new_manifest_json,source_id,index_generation,index_digest,package_digest,backup_path,
		backup_digest,phase,last_error,created_at,updated_at FROM app_update_transactions WHERE update_id=?`, transactionID))
}

func (s *Store) GetActiveAppUpdate(ctx context.Context, appID string) (AppUpdateTransaction, error) {
	return scanAppUpdate(s.db.QueryRowContext(ctx, `SELECT update_id,app_id,old_version,old_digest,old_manifest_json,
		new_version,new_digest,new_manifest_json,source_id,index_generation,index_digest,package_digest,backup_path,
		backup_digest,phase,last_error,created_at,updated_at FROM app_update_transactions
		WHERE app_id=? AND phase NOT IN ('rolled-back','committed') ORDER BY created_at DESC LIMIT 1`, appID))
}

func (s *Store) MarkInterruptedAppUpdatesForReconciliation(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, errors.New("app update recovery limit must be between 1 and 1000")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin interrupted app update recovery: %w", err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT update_id,app_id FROM app_update_transactions
		WHERE phase NOT IN ('rolled-back','committed','needs-reconciliation') ORDER BY updated_at,update_id LIMIT ?`, limit)
	if err != nil {
		return 0, fmt.Errorf("list interrupted app updates: %w", err)
	}
	type interrupted struct{ id, appID string }
	var pending []interrupted
	for rows.Next() {
		var item interrupted
		if err := rows.Scan(&item.id, &item.appID); err != nil {
			rows.Close()
			return 0, err
		}
		pending = append(pending, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	message := "HomeOS started while this update was incomplete; root-local reconciliation is required"
	for _, item := range pending {
		if _, err := tx.ExecContext(ctx, "UPDATE app_update_transactions SET phase='needs-reconciliation',last_error=?,updated_at=? WHERE update_id=?",
			message, timestamp(now), item.id); err != nil {
			return 0, fmt.Errorf("hold interrupted app update %q: %w", item.id, err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)",
			item.appID, "update-needs-reconciliation", message, timestamp(now)); err != nil {
			return 0, fmt.Errorf("record interrupted app update %q: %w", item.id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit interrupted app update holds: %w", err)
	}
	return len(pending), nil
}

func (s *Store) ListAppUpdatesNeedingReconciliation(ctx context.Context, limit int) ([]AppUpdateTransaction, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("app update reconciliation limit must be between 1 and 1000")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT update_id,app_id,old_version,old_digest,old_manifest_json,
		new_version,new_digest,new_manifest_json,source_id,index_generation,index_digest,package_digest,backup_path,
		backup_digest,phase,last_error,created_at,updated_at FROM app_update_transactions
		WHERE phase='needs-reconciliation' ORDER BY updated_at,update_id LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list app update reconciliations: %w", err)
	}
	defer rows.Close()
	transactions := make([]AppUpdateTransaction, 0)
	for rows.Next() {
		var item AppUpdateTransaction
		var oldManifest, newManifest, createdAt, updatedAt string
		if err := rows.Scan(&item.ID, &item.AppID, &item.OldVersion, &item.OldDigest, &oldManifest,
			&item.NewVersion, &item.NewDigest, &newManifest, &item.SourceID, &item.IndexGeneration,
			&item.IndexDigest, &item.PackageDigest, &item.BackupPath, &item.BackupDigest, &item.Phase,
			&item.LastError, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		item.OldManifest = json.RawMessage(oldManifest)
		item.NewManifest = json.RawMessage(newManifest)
		if item.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		if item.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
			return nil, err
		}
		transactions = append(transactions, item)
	}
	return transactions, rows.Err()
}

// ListCommittedAppUpdates returns the newest committed update records so the
// root-local updater can finish the journal mirror after a process exit between
// SQLite commit and journal publication.
func (s *Store) ListCommittedAppUpdates(ctx context.Context, limit int) ([]AppUpdateTransaction, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("committed app update limit must be between 1 and 1000")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT update_id,app_id,old_version,old_digest,old_manifest_json,
		new_version,new_digest,new_manifest_json,source_id,index_generation,index_digest,package_digest,backup_path,
		backup_digest,phase,last_error,created_at,updated_at FROM app_update_transactions
		WHERE phase='committed' ORDER BY updated_at DESC,update_id LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list committed app updates: %w", err)
	}
	defer rows.Close()
	transactions := make([]AppUpdateTransaction, 0)
	for rows.Next() {
		var item AppUpdateTransaction
		var oldManifest, newManifest, createdAt, updatedAt string
		if err := rows.Scan(&item.ID, &item.AppID, &item.OldVersion, &item.OldDigest,
			&oldManifest, &item.NewVersion, &item.NewDigest, &newManifest, &item.SourceID,
			&item.IndexGeneration, &item.IndexDigest, &item.PackageDigest, &item.BackupPath,
			&item.BackupDigest, &item.Phase, &item.LastError, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("scan committed app update: %w", err)
		}
		item.OldManifest = json.RawMessage(oldManifest)
		item.NewManifest = json.RawMessage(newManifest)
		if item.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		if item.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
			return nil, err
		}
		transactions = append(transactions, item)
	}
	return transactions, rows.Err()
}

func (s *Store) SetAppUpdatePhase(ctx context.Context, transactionID, phase, message string) error {
	if strings.TrimSpace(transactionID) == "" || (phase != "needs-reconciliation" && !appUpdatePhaseKnown(phase)) {
		return errors.New("app update ID or phase is invalid")
	}
	if phase == "needs-reconciliation" && strings.TrimSpace(message) == "" {
		return errors.New("app update reconciliation phase requires a reason")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin app update phase transaction: %w", err)
	}
	defer tx.Rollback()
	var current string
	var appID string
	if err := tx.QueryRowContext(ctx, "SELECT phase,app_id FROM app_update_transactions WHERE update_id=?", transactionID).Scan(&current, &appID); err != nil {
		return err
	}
	if !appUpdateTransitions[current][phase] {
		return fmt.Errorf("app update phase transition %q to %q is not allowed", current, phase)
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, "UPDATE app_update_transactions SET phase=?,last_error=?,updated_at=? WHERE update_id=? AND phase=?",
		phase, boundedUpdateMessage(message), timestamp(now), transactionID, current); err != nil {
		return fmt.Errorf("update app transaction phase: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)",
		appID, "update-"+phase, boundedUpdateMessage(message), timestamp(now)); err != nil {
		return fmt.Errorf("record app update phase: %w", err)
	}
	return tx.Commit()
}

// CommitAppUpdate atomically switches the installed manifest and closes the active transaction.
func (s *Store) CommitAppUpdate(ctx context.Context, transactionID string, app manifest.Manifest, event AuditEvent) error {
	if strings.TrimSpace(transactionID) == "" || strings.TrimSpace(event.RequestID) == "" ||
		strings.TrimSpace(event.ActorSubject) == "" || strings.TrimSpace(event.Target) == "" ||
		event.Action != "app.update" || event.Result != "success" {
		return errors.New("app update commit or audit fields are invalid")
	}
	if err := app.Validate(); err != nil {
		return fmt.Errorf("validate app update manifest: %w", err)
	}
	digest, err := app.Digest()
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(app)
	if err != nil {
		return fmt.Errorf("encode app update manifest: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin app update commit: %w", err)
	}
	defer tx.Rollback()
	var appID, oldDigest, newDigest, newVersion, phase string
	if err := tx.QueryRowContext(ctx, `SELECT app_id,old_digest,new_digest,new_version,phase FROM app_update_transactions WHERE update_id=?`, transactionID).
		Scan(&appID, &oldDigest, &newDigest, &newVersion, &phase); err != nil {
		return fmt.Errorf("read app update at commit: %w", err)
	}
	if phase != "committing" || app.AppID != appID || app.Version != newVersion || digest != newDigest {
		return errors.New("app update commit does not match its verified transaction")
	}
	if err := validatePreservedVolumeExports(ctx, tx, appID, app); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE apps SET publisher=?,source=?,version=?,digest=?,state='stopped',
		manifest_json=?,last_error='',updated_at=? WHERE app_id=? AND digest=? AND state='stopped'`,
		app.Publisher, app.Source, app.Version, digest, string(encoded), timestamp(time.Now()), appID, oldDigest)
	if err != nil {
		return fmt.Errorf("activate updated app manifest: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("installed app changed before update commit")
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, "UPDATE app_update_transactions SET phase='committed',last_error='',updated_at=? WHERE update_id=? AND phase='committing'", timestamp(now), transactionID); err != nil {
		return fmt.Errorf("commit app update transaction state: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)`,
		appID, "updated", "Updated to version "+app.Version, timestamp(now)); err != nil {
		return fmt.Errorf("record app update event: %w", err)
	}
	event.CreatedAt = now
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at)
		VALUES(?,?,?,?,?,?,?)`, event.RequestID, event.ActorSubject, event.DeviceID, event.Action, event.Target, event.Result, timestamp(now)); err != nil {
		return fmt.Errorf("audit app update commit: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit app update metadata: %w", err)
	}
	return nil
}

func validatePreservedVolumeExports(ctx context.Context, tx *sql.Tx, appID string, replacement manifest.Manifest) error {
	rows, err := tx.QueryContext(ctx, `SELECT app_id,manifest_json FROM apps WHERE app_id<>? AND state<>'removed' ORDER BY app_id`, appID)
	if err != nil {
		return fmt.Errorf("inspect installed shared-volume consumers: %w", err)
	}
	type consumerManifest struct {
		id       string
		manifest manifest.Manifest
	}
	consumers := make([]consumerManifest, 0)
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return fmt.Errorf("read installed shared-volume consumer: %w", err)
		}
		parsed, err := manifest.Parse([]byte(raw))
		if err != nil || parsed.AppID != id {
			rows.Close()
			return errors.New("cannot verify installed app manifests before updating shared-volume exports")
		}
		consumers = append(consumers, consumerManifest{id: id, manifest: parsed})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate installed shared-volume consumers: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close installed shared-volume consumer query: %w", err)
	}
	for _, consumer := range consumers {
		for _, service := range consumer.manifest.Services {
			for _, mount := range service.SharedStorage {
				if mount.SourceApp != appID {
					continue
				}
				preserved := false
				for _, export := range replacement.VolumeExports {
					if export.Name == mount.SourceExport && export.Volume == mount.SourceVolume && export.Subpath == mount.SourceSubpath {
						preserved = true
						break
					}
				}
				if !preserved {
					return fmt.Errorf("operation would invalidate managed storage used by installed app %q", consumer.id)
				}
			}
		}
	}
	return nil
}

// RollbackAppUpdate closes a confirmed rollback and records its failure audit atomically.
func (s *Store) RollbackAppUpdate(ctx context.Context, transactionID, message string, event AuditEvent) error {
	if strings.TrimSpace(transactionID) == "" || strings.TrimSpace(message) == "" ||
		strings.TrimSpace(event.RequestID) == "" || strings.TrimSpace(event.ActorSubject) == "" ||
		strings.TrimSpace(event.Target) == "" || event.Action != "app.update" || event.Result != "failure" {
		return errors.New("app update rollback or audit fields are invalid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin app update rollback: %w", err)
	}
	defer tx.Rollback()
	var appID, oldDigest, phase, appDigest, appState string
	if err := tx.QueryRowContext(ctx, `SELECT app_id,old_digest,phase FROM app_update_transactions WHERE update_id=?`, transactionID).
		Scan(&appID, &oldDigest, &phase); err != nil {
		return fmt.Errorf("read app update before rollback commit: %w", err)
	}
	if phase != "rolling-back" {
		return errors.New("app update is not in the rolling-back phase")
	}
	if err := tx.QueryRowContext(ctx, "SELECT digest,state FROM apps WHERE app_id=?", appID).Scan(&appDigest, &appState); err != nil {
		return fmt.Errorf("read installed app before rollback commit: %w", err)
	}
	if appDigest != oldDigest || appState != "stopped" {
		return errors.New("installed app is not confirmed at the stopped old version")
	}
	now := time.Now().UTC()
	message = boundedUpdateMessage(message)
	if _, err := tx.ExecContext(ctx, `UPDATE app_update_transactions SET phase='rolled-back',last_error=?,updated_at=? WHERE update_id=? AND phase='rolling-back'`,
		message, timestamp(now), transactionID); err != nil {
		return fmt.Errorf("close rolled-back app update: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)`,
		appID, "update-rolled-back", message, timestamp(now)); err != nil {
		return fmt.Errorf("record app update rollback: %w", err)
	}
	event.CreatedAt = now
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at)
		VALUES(?,?,?,?,?,?,?)`, event.RequestID, event.ActorSubject, event.DeviceID, event.Action, event.Target, event.Result, timestamp(now)); err != nil {
		return fmt.Errorf("audit app update rollback: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit app update rollback metadata: %w", err)
	}
	return nil
}

func validateAppUpdateTransaction(transaction AppUpdateTransaction) error {
	if strings.TrimSpace(transaction.ID) == "" || strings.TrimSpace(transaction.AppID) == "" ||
		transaction.Phase != "prepared" || transaction.IndexGeneration == 0 ||
		!updateSourceIDPattern.MatchString(transaction.SourceID) || !validUpdateDigest(transaction.OldDigest) ||
		!validUpdateDigest(transaction.NewDigest) || !validUpdateDigest(transaction.IndexDigest) ||
		!validUpdateDigest(transaction.PackageDigest) || !validUpdateDigest(transaction.BackupDigest) ||
		len(transaction.OldManifest) == 0 || len(transaction.NewManifest) == 0 ||
		!filepath.IsAbs(transaction.BackupPath) || filepath.Clean(transaction.BackupPath) != transaction.BackupPath || strings.Contains(transaction.BackupPath, "\x00") {
		return errors.New("app update transaction fields are invalid")
	}
	return nil
}

func validUpdateDigest(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	digest := strings.TrimPrefix(value, "sha256:")
	_, err := hex.DecodeString(digest)
	return err == nil && strings.ToLower(digest) == digest
}

func appUpdatePhaseKnown(value string) bool {
	_, exists := appUpdateTransitions[value]
	return exists || value == "rolled-back" || value == "committed"
}

func scanAppUpdate(row *sql.Row) (AppUpdateTransaction, error) {
	var transaction AppUpdateTransaction
	var generation uint64
	var createdAt, updatedAt string
	var oldManifest, newManifest string
	err := row.Scan(&transaction.ID, &transaction.AppID, &transaction.OldVersion, &transaction.OldDigest,
		&oldManifest, &transaction.NewVersion, &transaction.NewDigest, &newManifest,
		&transaction.SourceID, &generation, &transaction.IndexDigest, &transaction.PackageDigest,
		&transaction.BackupPath, &transaction.BackupDigest, &transaction.Phase, &transaction.LastError, &createdAt, &updatedAt)
	if err != nil {
		return AppUpdateTransaction{}, err
	}
	transaction.IndexGeneration = generation
	transaction.OldManifest = json.RawMessage(oldManifest)
	transaction.NewManifest = json.RawMessage(newManifest)
	if transaction.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return AppUpdateTransaction{}, err
	}
	if transaction.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
		return AppUpdateTransaction{}, err
	}
	return transaction, nil
}

func boundedUpdateMessage(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 2048 {
		return value[:2048]
	}
	return value
}
