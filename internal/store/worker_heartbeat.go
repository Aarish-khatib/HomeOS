package store

import (
	"context"
	"errors"
	"regexp"
	"time"
)

var (
	ErrWorkerAuthenticationUnavailable = errors.New("worker authentication is unavailable")
	ErrWorkerProofReplay               = errors.New("worker proof was already used")
	ErrWorkerProofLimit                = errors.New("worker proof rate limit reached")
	ErrWorkerJobProgressRateLimit      = errors.New("Minecraft client progress rate limit reached")
	workerProofRequestIDPattern        = regexp.MustCompile(`^[A-Za-z0-9._-]{20,128}$`)
)

const (
	WorkerProofReplayRetention = 2 * time.Minute
	MaxWorkerProofsPerWindow   = 64
)

// GetWorkerForAuthentication returns the enrolled key and state for internal
// proof verification. API handlers must never serialize the returned public key.
func (s *Store) GetWorkerForAuthentication(ctx context.Context, workerID string) (Worker, error) {
	if !validRecoveryDeviceID(workerID) {
		return Worker{}, ErrWorkerAuthenticationUnavailable
	}
	worker, err := scanWorker(s.db.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil {
		return Worker{}, ErrWorkerAuthenticationUnavailable
	}
	return worker, nil
}

// RecordWorkerHeartbeat atomically consumes a proof request ID and updates the
// owner's last-seen timestamp. Expired replay records are pruned on each write;
// each worker may retain no more than MaxWorkerProofsPerWindow live records.
func (s *Store) RecordWorkerHeartbeat(ctx context.Context, workerID, requestID string, now time.Time) error {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validRecoveryDeviceID(workerID) || !workerProofRequestIDPattern.MatchString(requestID) || now.IsZero() {
		return ErrWorkerAuthenticationUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("worker heartbeat transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM worker_proof_nonces WHERE expires_at<=?`, timestamp(now)); err != nil {
		return errors.New("worker replay records could not be pruned")
	}
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil || worker.State != "active" {
		return ErrWorkerAuthenticationUnavailable
	}
	activeOwner, err := hasActiveWorkerOwner(ctx, tx, worker.OwnerSubject, now)
	if err != nil || !activeOwner {
		return ErrWorkerAuthenticationUnavailable
	}
	var liveProofs int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_proof_nonces WHERE worker_id=? AND expires_at>?`, workerID, timestamp(now)).Scan(&liveProofs); err != nil {
		return errors.New("worker replay records could not be checked")
	}
	if liveProofs >= MaxWorkerProofsPerWindow {
		return ErrWorkerProofLimit
	}
	insert, err := tx.ExecContext(ctx, `INSERT INTO worker_proof_nonces(worker_id,request_id,expires_at) VALUES(?,?,?)
		ON CONFLICT(worker_id,request_id) DO NOTHING`, workerID, requestID, timestamp(now.Add(WorkerProofReplayRetention)))
	if err != nil {
		return errors.New("worker replay record could not be stored")
	}
	inserted, err := insert.RowsAffected()
	if err != nil {
		return errors.New("worker replay record could not be checked")
	}
	if inserted != 1 {
		return ErrWorkerProofReplay
	}
	result, err := tx.ExecContext(ctx, `UPDATE homeos_workers SET last_seen_at=? WHERE worker_id=? AND state='active'`, timestamp(now), workerID)
	if err != nil {
		return errors.New("worker heartbeat timestamp could not be updated")
	}
	updated, err := result.RowsAffected()
	if err != nil || updated != 1 {
		return ErrWorkerAuthenticationUnavailable
	}
	if err := tx.Commit(); err != nil {
		return errors.New("worker heartbeat transaction could not commit")
	}
	return nil
}
