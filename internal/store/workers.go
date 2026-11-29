package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrWorkerExists             = errors.New("worker is already registered")
	ErrWorkerPairingUnavailable = errors.New("worker pairing is unavailable")
	ErrWorkerStateConflict      = errors.New("worker state transition is not allowed")
	ErrWorkerLimitReached       = errors.New("worker inventory limit is reached")
)

const (
	WorkerPairingLifetime = 10 * time.Minute
	MaxWorkerCapabilities = 16
	MaxWorkersPerOwner    = 256
)

var workerCapabilityPattern = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,31}$`)

// CreateWorkerPairing atomically replaces the owner's unredeemed code for this
// worker ID and records the audit event. Only the hash is persisted.
func (s *Store) CreateWorkerPairing(ctx context.Context, ownerSubject, workerID, codeHash string, expiresAt time.Time, event AuditEvent) error {
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(workerID) || !validWorkerCodeHash(codeHash) ||
		!validWorkerAudit(event, ownerSubject, workerID) {
		return errors.New("worker pairing fields are invalid")
	}
	now := time.Now().UTC()
	if !expiresAt.After(now) || expiresAt.After(now.Add(WorkerPairingLifetime)) {
		return ErrWorkerPairingUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("worker pairing transaction could not start")
	}
	defer tx.Rollback()
	var ownerCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM household_users u JOIN role_grants g ON g.user_subject=u.subject
		WHERE u.subject=? AND u.disabled=0 AND g.device_id='' AND g.app_id='' AND g.role='owner' AND (g.expires_at='' OR g.expires_at>?)`,
		ownerSubject, timestamp(now)).Scan(&ownerCount); err != nil || ownerCount == 0 {
		return ErrWorkerPairingUnavailable
	}
	var workerCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_workers WHERE worker_id=?`, workerID).Scan(&workerCount); err != nil {
		return errors.New("worker registry could not be checked")
	}
	if workerCount != 0 {
		return ErrWorkerExists
	}
	var currentWorkers, pendingPairings int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_workers WHERE owner_subject=?`, ownerSubject).Scan(&currentWorkers); err != nil {
		return errors.New("worker inventory limit could not be checked")
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_pairing_codes WHERE owner_subject=? AND worker_id<>? AND consumed_at='' AND expires_at>?`,
		ownerSubject, workerID, timestamp(now)).Scan(&pendingPairings); err != nil {
		return errors.New("worker pairing limit could not be checked")
	}
	if currentWorkers+pendingPairings >= MaxWorkersPerOwner {
		return ErrWorkerLimitReached
	}
	var existingOwner string
	err = tx.QueryRowContext(ctx, `SELECT owner_subject FROM worker_pairing_codes WHERE worker_id=?`, workerID).Scan(&existingOwner)
	if err == nil {
		if existingOwner != ownerSubject {
			return ErrWorkerPairingUnavailable
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM worker_pairing_codes WHERE worker_id=?`, workerID); err != nil {
			return errors.New("previous worker pairing could not be replaced")
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return errors.New("previous worker pairing could not be checked")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO worker_pairing_codes(worker_id,owner_subject,code_hash,expires_at,consumed_at,created_at)
		VALUES(?,?,?,?, '', ?)`, workerID, ownerSubject, codeHash, timestamp(expiresAt), timestamp(now)); err != nil {
		return ErrWorkerPairingUnavailable
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return errors.New("worker pairing audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("worker pairing transaction could not commit")
	}
	return nil
}

// RedeemWorkerPairing consumes a valid pairing hash and registers the worker
// in one transaction. Owner identity comes only from the stored pairing row.
func (s *Store) RedeemWorkerPairing(ctx context.Context, codeHash string, worker Worker, event AuditEvent) (Worker, error) {
	if !validWorkerCodeHash(codeHash) || worker.OwnerSubject != "" || !validWorker(worker) ||
		(worker.State != "" && worker.State != "active") || worker.PairedAt.IsZero() == false || worker.LastSeenAt != nil {
		return Worker{}, ErrWorkerPairingUnavailable
	}
	capabilities, err := normalizeWorkerCapabilities(worker.Capabilities)
	if err != nil {
		return Worker{}, err
	}
	capabilitiesJSON, err := json.Marshal(capabilities)
	if err != nil {
		return Worker{}, errors.New("worker capabilities could not be encoded")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Worker{}, errors.New("worker redemption transaction could not start")
	}
	defer tx.Rollback()
	var ownerSubject, pairedExpires string
	err = tx.QueryRowContext(ctx, `SELECT owner_subject,expires_at FROM worker_pairing_codes
		WHERE code_hash=? AND worker_id=? AND consumed_at=''`, codeHash, worker.ID).Scan(&ownerSubject, &pairedExpires)
	if err != nil {
		return Worker{}, ErrWorkerPairingUnavailable
	}
	expiresAt, err := parseTimestamp(pairedExpires)
	if err != nil || !expiresAt.After(time.Now()) || !validWorkerOwner(ownerSubject) {
		return Worker{}, ErrWorkerPairingUnavailable
	}
	if active, ownerErr := hasActiveWorkerOwner(ctx, tx, ownerSubject, time.Now()); ownerErr != nil || !active {
		return Worker{}, ErrWorkerPairingUnavailable
	}
	if event.Target != worker.ID {
		return Worker{}, ErrWorkerPairingUnavailable
	}
	var collision int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_workers WHERE worker_id=? OR public_key=?`, worker.ID, worker.PublicKey).Scan(&collision); err != nil {
		return Worker{}, errors.New("worker registry could not be checked")
	}
	if collision != 0 {
		return Worker{}, ErrWorkerExists
	}
	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx, `UPDATE worker_pairing_codes SET consumed_at=? WHERE code_hash=? AND worker_id=? AND owner_subject=? AND consumed_at='' AND expires_at>?`,
		timestamp(now), codeHash, worker.ID, ownerSubject, timestamp(now))
	if err != nil {
		return Worker{}, ErrWorkerPairingUnavailable
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return Worker{}, ErrWorkerPairingUnavailable
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO homeos_workers(worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at)
		VALUES(?,?,?,?,?,?, 'active', ?, '')`, worker.ID, ownerSubject, worker.PublicKey, worker.Label, worker.Platform,
		string(capabilitiesJSON), timestamp(now)); err != nil {
		return Worker{}, ErrWorkerExists
	}
	event.ActorSubject = ownerSubject
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return Worker{}, errors.New("worker redemption audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return Worker{}, errors.New("worker redemption transaction could not commit")
	}
	worker.OwnerSubject = ownerSubject
	worker.Capabilities = capabilities
	worker.State = "active"
	worker.PairedAt = now
	worker.LastSeenAt = nil
	return worker, nil
}

// ListWorkers returns only workers owned by ownerSubject, in a stable order.
func (s *Store) ListWorkers(ctx context.Context, ownerSubject string) ([]Worker, error) {
	if !validWorkerOwner(ownerSubject) {
		return nil, errors.New("worker owner is invalid")
	}
	if active, err := hasActiveWorkerOwner(ctx, s.db, ownerSubject, time.Now()); err != nil || !active {
		return nil, errors.New("worker inventory is unavailable")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE owner_subject=? ORDER BY worker_id LIMIT ?`, ownerSubject, MaxWorkersPerOwner+1)
	if err != nil {
		return nil, errors.New("worker inventory is unavailable")
	}
	defer rows.Close()
	workers := make([]Worker, 0)
	for rows.Next() {
		var worker Worker
		var capabilitiesJSON, pairedAt, lastSeenAt string
		if err := rows.Scan(&worker.ID, &worker.OwnerSubject, &worker.PublicKey, &worker.Label, &worker.Platform,
			&capabilitiesJSON, &worker.State, &pairedAt, &lastSeenAt); err != nil {
			return nil, errors.New("worker inventory could not be read")
		}
		if err := json.Unmarshal([]byte(capabilitiesJSON), &worker.Capabilities); err != nil || normalizeStoredWorkerCapabilities(worker.Capabilities) != nil {
			return nil, errors.New("stored worker capabilities are invalid")
		}
		if worker.PairedAt, err = parseTimestamp(pairedAt); err != nil {
			return nil, errors.New("stored worker timestamp is invalid")
		}
		if lastSeenAt != "" {
			parsed, parseErr := parseTimestamp(lastSeenAt)
			if parseErr != nil {
				return nil, errors.New("stored worker timestamp is invalid")
			}
			worker.LastSeenAt = &parsed
		}
		workers = append(workers, worker)
		if len(workers) > MaxWorkersPerOwner {
			return nil, errors.New("worker inventory exceeds its safety limit")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("worker inventory could not be read")
	}
	return workers, nil
}

// SetWorkerState changes state for an owner-owned worker and audits the update
// atomically. A revoked worker is terminal; same-state requests are idempotent.
func (s *Store) SetWorkerState(ctx context.Context, ownerSubject, workerID, state string, event AuditEvent) (Worker, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(workerID) ||
		(state != "active" && state != "paused" && state != "revoked") || !validWorkerAudit(event, ownerSubject, workerID) {
		return Worker{}, ErrWorkerStateConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Worker{}, errors.New("worker state transaction could not start")
	}
	defer tx.Rollback()
	if active, ownerErr := hasActiveWorkerOwner(ctx, tx, ownerSubject, time.Now()); ownerErr != nil || !active {
		return Worker{}, ErrWorkerPairingUnavailable
	}
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=? AND owner_subject=?`, workerID, ownerSubject))
	if errors.Is(err, sql.ErrNoRows) {
		return Worker{}, ErrWorkerPairingUnavailable
	}
	if err != nil {
		return Worker{}, errors.New("worker state could not be loaded")
	}
	if worker.State == "revoked" && state != "revoked" ||
		worker.State != "revoked" && !validWorkerTransition(worker.State, state) {
		return Worker{}, ErrWorkerStateConflict
	}
	result, err := tx.ExecContext(ctx, `UPDATE homeos_workers SET state=? WHERE worker_id=? AND owner_subject=? AND state=?`, state, workerID, ownerSubject, worker.State)
	if err != nil {
		return Worker{}, errors.New("worker state could not be updated")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return Worker{}, ErrWorkerStateConflict
	}
	if state == "paused" {
		if err := pauseWorkerJobs(ctx, tx, workerID, time.Now().UTC()); err != nil {
			return Worker{}, errors.New("active worker jobs could not be returned to the queue")
		}
	}
	if state == "revoked" {
		if err := revokeWorkerJobs(ctx, tx, workerID, time.Now().UTC()); err != nil {
			return Worker{}, errors.New("active worker jobs could not be reconciled")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='cancelled',updated_at=?
			WHERE worker_id=? AND state='queued'`, timestamp(time.Now().UTC()), workerID); err != nil {
			return Worker{}, errors.New("queued Minecraft client jobs could not be cancelled")
		}
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return Worker{}, errors.New("worker state audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return Worker{}, errors.New("worker state transaction could not commit")
	}
	worker.State = state
	return worker, nil
}

func scanWorker(row *sql.Row) (Worker, error) {
	var worker Worker
	var capabilitiesJSON, pairedAt, lastSeenAt string
	if err := row.Scan(&worker.ID, &worker.OwnerSubject, &worker.PublicKey, &worker.Label, &worker.Platform,
		&capabilitiesJSON, &worker.State, &pairedAt, &lastSeenAt); err != nil {
		return Worker{}, err
	}
	if err := json.Unmarshal([]byte(capabilitiesJSON), &worker.Capabilities); err != nil || normalizeStoredWorkerCapabilities(worker.Capabilities) != nil {
		return Worker{}, errors.New("stored worker capabilities are invalid")
	}
	var err error
	if worker.PairedAt, err = parseTimestamp(pairedAt); err != nil {
		return Worker{}, err
	}
	if lastSeenAt != "" {
		parsed, parseErr := parseTimestamp(lastSeenAt)
		if parseErr != nil {
			return Worker{}, parseErr
		}
		worker.LastSeenAt = &parsed
	}
	return worker, nil
}

func insertWorkerAudit(ctx context.Context, tx *sql.Tx, event AuditEvent) error {
	if strings.TrimSpace(event.RequestID) == "" || strings.TrimSpace(event.ActorSubject) == "" ||
		strings.TrimSpace(event.Action) == "" || strings.TrimSpace(event.Target) == "" || event.Result != "success" {
		return errors.New("worker audit fields are invalid")
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at)
		VALUES(?,?,?,?,?,?,?)`, event.RequestID, event.ActorSubject, event.DeviceID, event.Action, event.Target, event.Result,
		timestamp(time.Now().UTC()))
	return err
}

type workerQueryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func hasActiveWorkerOwner(ctx context.Context, queryer workerQueryRower, ownerSubject string, now time.Time) (bool, error) {
	var count int
	err := queryer.QueryRowContext(ctx, `SELECT COUNT(*) FROM household_users u JOIN role_grants g ON g.user_subject=u.subject
		WHERE u.subject=? AND u.disabled=0 AND g.device_id='' AND g.app_id='' AND g.role='owner' AND (g.expires_at='' OR g.expires_at>?)`,
		ownerSubject, timestamp(now)).Scan(&count)
	return count > 0, err
}

func validWorkerAudit(event AuditEvent, ownerSubject, workerID string) bool {
	return strings.TrimSpace(event.RequestID) != "" && event.ActorSubject == ownerSubject &&
		strings.TrimSpace(event.Action) != "" && event.Target == workerID && event.Result == "success"
}

func validWorker(worker Worker) bool {
	if !validRecoveryDeviceID(worker.ID) || !validWorkerText(worker.Label, 128) || worker.Label != strings.TrimSpace(worker.Label) {
		return false
	}
	switch worker.Platform {
	case "linux", "windows", "macos", "android":
	default:
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(worker.PublicKey)
	if err != nil || len(decoded) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(decoded) != worker.PublicKey {
		return false
	}
	return normalizeStoredWorkerCapabilities(worker.Capabilities) == nil
}

func normalizeStoredWorkerCapabilities(capabilities []string) error {
	if len(capabilities) == 0 || len(capabilities) > MaxWorkerCapabilities {
		return errors.New("worker capability count is invalid")
	}
	seen := make(map[string]struct{}, len(capabilities))
	for _, capability := range capabilities {
		if !workerCapabilityPattern.MatchString(capability) {
			return errors.New("worker capability is invalid")
		}
		if _, ok := seen[capability]; ok {
			return errors.New("worker capabilities must be unique")
		}
		seen[capability] = struct{}{}
	}
	return nil
}

func normalizeWorkerCapabilities(capabilities []string) ([]string, error) {
	if err := normalizeStoredWorkerCapabilities(capabilities); err != nil {
		return nil, err
	}
	canonical := append([]string(nil), capabilities...)
	sort.Strings(canonical)
	return canonical, nil
}

func validWorkerCodeHash(hash string) bool {
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		return false
	}
	decoded, err := hex.DecodeString(hash)
	return err == nil && len(decoded) == 32
}

func validWorkerOwner(subject string) bool {
	return validWorkerText(subject, 256) && strings.TrimSpace(subject) == subject
}

func validWorkerText(value string, maxRunes int) bool {
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxRunes {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validWorkerTransition(current, target string) bool {
	if current == target {
		return true
	}
	switch current {
	case "active":
		return target == "paused" || target == "revoked"
	case "paused":
		return target == "active" || target == "revoked"
	default:
		return false
	}
}
