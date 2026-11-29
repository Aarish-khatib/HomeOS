package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"homeos/internal/workerjob"
)

const (
	WorkerJobWordCountType              = workerjob.WordCountType
	WorkerJobCSVSummaryType             = workerjob.CSVSummaryType
	WorkerJobJSONSummaryType            = workerjob.JSONSummaryType
	WorkerJobLogSummaryType             = workerjob.LogSummaryType
	WorkerJobMarkdownHeadingSummaryType = workerjob.MarkdownHeadingSummaryType
	MaxWorkerJobInputBytes              = workerjob.MaxInputBytes
	MaxWorkerJobResultSize              = workerjob.MaxResultBytes
	MaxActiveWorkerJobs                 = 64
	MaxRetainedWorkerJobs               = 10000
	MaxWorkerJobAttempts                = 3
	MaxWorkerLeaseSweepWorkers          = 256
	MaxWorkerPoolCandidates             = 64
	WorkerJobLeaseDuration              = 2 * time.Minute
)

var (
	ErrWorkerJobUnavailable  = errors.New("worker job is unavailable")
	ErrWorkerJobConflict     = errors.New("worker job state conflict")
	ErrWorkerJobCapacity     = errors.New("worker job capacity reached")
	ErrWorkerJobIncompatible = errors.New("worker does not support this job type")
)

// ReconcileExpiredWorkerJobs applies the existing expiry policy to a bounded
// set of workers across both worker job tables. It never starts or replays a
// job; Minecraft operations that require inspection remain held for review.
func (s *Store) ReconcileExpiredWorkerJobs(ctx context.Context, now time.Time) error {
	if now.IsZero() {
		return errors.New("worker lease sweep time is invalid")
	}
	now = now.UTC()
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("worker lease sweep transaction could not start")
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT worker_id FROM worker_jobs WHERE state='leased' AND lease_expires_at<=?
		UNION SELECT worker_id FROM minecraft_client_jobs WHERE state='leased' AND lease_expires_at<=?
		ORDER BY worker_id LIMIT ?`, timestamp(now), timestamp(now), MaxWorkerLeaseSweepWorkers)
	if err != nil {
		return errors.New("expired worker lease IDs could not be selected")
	}
	workerIDs := make([]string, 0, MaxWorkerLeaseSweepWorkers)
	for rows.Next() {
		var workerID string
		if err := rows.Scan(&workerID); err != nil {
			_ = rows.Close()
			return errors.New("expired worker lease ID could not be read")
		}
		if !validRecoveryDeviceID(workerID) {
			_ = rows.Close()
			return errors.New("expired worker lease ID is invalid")
		}
		workerIDs = append(workerIDs, workerID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return errors.New("expired worker lease IDs could not be enumerated")
	}
	if err := rows.Close(); err != nil {
		return errors.New("expired worker lease IDs could not be closed")
	}
	for _, workerID := range workerIDs {
		if err := expireWorkerJobs(ctx, tx, workerID, now); err != nil {
			return errors.New("expired worker jobs could not be reconciled")
		}
		if err := expireMinecraftClientJobs(ctx, tx, workerID, "", now); err != nil {
			return errors.New("expired Minecraft client jobs could not be reconciled")
		}
	}
	if err := tx.Commit(); err != nil {
		return errors.New("worker lease sweep transaction could not commit")
	}
	return nil
}

// CreateWorkerJob stores only the fixed text operation and commits its owner
// audit event in the same transaction.
func (s *Store) CreateWorkerJob(ctx context.Context, job WorkerJob, event AuditEvent) (WorkerJob, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if job.RoutingMode == "" {
		job.RoutingMode = "pinned"
	}
	if !validWorkerJobID(job.ID) || !validWorkerOwner(job.OwnerSubject) || !validRecoveryDeviceID(job.WorkerID) ||
		workerjob.ValidateInput(job.Type, job.InputText) != nil ||
		job.RoutingMode != "pinned" || len(job.CandidateIDs) != 0 ||
		job.State != "" && job.State != "queued" || job.Attempt != 0 || job.LeaseToken != "" || job.LeaseTokenHash != "" ||
		job.LeaseExpiresAt != nil || job.Result != nil || !validWorkerJobAudit(event, job.OwnerSubject, job.ID, "worker.job.create") {
		return WorkerJob{}, errors.New("worker job fields are invalid")
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WorkerJob{}, errors.New("worker job transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, job.WorkerID))
	if err != nil || worker.OwnerSubject != job.OwnerSubject || worker.State != "active" {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	if !workerSupportsJobType(worker, job.Type) {
		return WorkerJob{}, ErrWorkerJobIncompatible
	}
	activeOwner, err := hasActiveWorkerOwner(ctx, tx, job.OwnerSubject, now)
	if err != nil || !activeOwner {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	if err := prepareWorkerJobCapacity(ctx, tx, job.OwnerSubject, now); err != nil {
		return WorkerJob{}, err
	}
	job.State = "queued"
	job.CreatedAt = now
	job.UpdatedAt = now
	if _, err := tx.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,routing_mode,job_type,input_text,state,attempt,created_at,updated_at)
		VALUES(?,?,?,'pinned',?,?,'queued',0,?,?)`, job.ID, job.OwnerSubject, job.WorkerID, job.Type, job.InputText, timestamp(now), timestamp(now)); err != nil {
		return WorkerJob{}, errors.New("worker job could not be stored")
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return WorkerJob{}, errors.New("worker job audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return WorkerJob{}, errors.New("worker job transaction could not commit")
	}
	return job, nil
}

// CreateWorkerPoolJob stores a fixed deterministic text job and an explicit,
// same-owner candidate set in the same transaction as its audit event.
func (s *Store) CreateWorkerPoolJob(ctx context.Context, job WorkerJob, candidateIDs []string, event AuditEvent) (WorkerJob, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if job.RoutingMode == "" {
		job.RoutingMode = "pool"
	}
	if !validWorkerJobID(job.ID) || !validWorkerOwner(job.OwnerSubject) || job.WorkerID != "" || job.RoutingMode != "pool" ||
		len(job.CandidateIDs) != 0 || workerjob.ValidateInput(job.Type, job.InputText) != nil ||
		len(candidateIDs) < 2 || len(candidateIDs) > MaxWorkerPoolCandidates ||
		job.State != "" && job.State != "queued" || job.Attempt != 0 || job.LeaseToken != "" || job.LeaseTokenHash != "" ||
		job.LeaseExpiresAt != nil || job.Result != nil || !validWorkerJobAudit(event, job.OwnerSubject, job.ID, "worker.job.pool.create") {
		return WorkerJob{}, errors.New("worker pool job fields are invalid")
	}
	candidates := append([]string(nil), candidateIDs...)
	sort.Strings(candidates)
	for index, candidateID := range candidates {
		if !validRecoveryDeviceID(candidateID) || index > 0 && candidates[index-1] == candidateID {
			return WorkerJob{}, errors.New("worker pool candidates are invalid")
		}
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WorkerJob{}, errors.New("worker pool job transaction could not start")
	}
	defer tx.Rollback()
	activeOwner, err := hasActiveWorkerOwner(ctx, tx, job.OwnerSubject, now)
	if err != nil || !activeOwner {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	for _, candidateID := range candidates {
		worker, readErr := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
			FROM homeos_workers WHERE worker_id=?`, candidateID))
		if readErr != nil || worker.OwnerSubject != job.OwnerSubject || worker.State != "active" {
			return WorkerJob{}, ErrWorkerJobUnavailable
		}
		if !workerSupportsJobType(worker, job.Type) {
			return WorkerJob{}, ErrWorkerJobIncompatible
		}
	}
	if err := prepareWorkerJobCapacity(ctx, tx, job.OwnerSubject, now); err != nil {
		return WorkerJob{}, err
	}
	job.State = "queued"
	job.RoutingMode = "pool"
	job.CandidateIDs = candidates
	job.CreatedAt = now
	job.UpdatedAt = now
	if _, err := tx.ExecContext(ctx, `INSERT INTO worker_jobs(job_id,owner_subject,worker_id,routing_mode,job_type,input_text,state,attempt,created_at,updated_at)
		VALUES(?,?,NULL,'pool',?,?,'queued',0,?,?)`, job.ID, job.OwnerSubject, job.Type, job.InputText, timestamp(now), timestamp(now)); err != nil {
		return WorkerJob{}, errors.New("worker pool job could not be stored")
	}
	for _, candidateID := range candidates {
		if _, err := tx.ExecContext(ctx, `INSERT INTO worker_job_candidates(job_id,worker_id) VALUES(?,?)`, job.ID, candidateID); err != nil {
			return WorkerJob{}, errors.New("worker pool candidate could not be stored")
		}
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return WorkerJob{}, errors.New("worker pool job audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return WorkerJob{}, errors.New("worker pool job transaction could not commit")
	}
	return job, nil
}

func prepareWorkerJobCapacity(ctx context.Context, tx *sql.Tx, ownerSubject string, now time.Time) error {
	if err := pruneWorkerJobs(ctx, tx, now); err != nil {
		return errors.New("worker job retention could not be applied")
	}
	var activeCount, retainedCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_jobs WHERE owner_subject=? AND state IN ('queued','leased')`, ownerSubject).Scan(&activeCount); err != nil {
		return errors.New("active worker job limit could not be checked")
	}
	if activeCount >= MaxActiveWorkerJobs {
		return ErrWorkerJobCapacity
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_jobs`).Scan(&retainedCount); err != nil {
		return errors.New("worker job retention limit could not be checked")
	}
	if retainedCount >= MaxRetainedWorkerJobs {
		return ErrWorkerJobCapacity
	}
	return nil
}

// GetWorkerJob returns an owner-scoped summary. Expired leases for the selected
// worker are reconciled before the summary is read.
func (s *Store) GetWorkerJob(ctx context.Context, ownerSubject, workerID, jobID string, now time.Time) (WorkerJob, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(workerID) || !validWorkerJobID(jobID) || now.IsZero() {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WorkerJob{}, errors.New("worker job read transaction could not start")
	}
	defer tx.Rollback()
	active, err := hasActiveWorkerOwner(ctx, tx, ownerSubject, now)
	if err != nil || !active {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	var workerOwned int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM homeos_workers WHERE worker_id=? AND owner_subject=?`, workerID, ownerSubject).Scan(&workerOwned); err != nil {
		return WorkerJob{}, errors.New("worker ownership could not be checked")
	}
	if workerOwned != 1 {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	if err := expireWorkerJobs(ctx, tx, workerID, now); err != nil {
		return WorkerJob{}, errors.New("expired worker jobs could not be reconciled")
	}
	job, err := scanWorkerJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at,routing_mode
		FROM worker_jobs WHERE owner_subject=? AND worker_id=? AND job_id=?`, ownerSubject, workerID, jobID))
	if errors.Is(err, sql.ErrNoRows) {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	if err != nil {
		return WorkerJob{}, errors.New("worker job could not be read")
	}
	if err := tx.Commit(); err != nil {
		return WorkerJob{}, errors.New("worker job read transaction could not commit")
	}
	job.InputText = ""
	job.LeaseTokenHash = ""
	return job, nil
}

// GetWorkerPoolJob returns an owner-scoped pool summary without returning the
// submitted text or lease hash. Expired current assignments are reconciled.
func (s *Store) GetWorkerPoolJob(ctx context.Context, ownerSubject, jobID string, now time.Time) (WorkerJob, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validWorkerOwner(ownerSubject) || !validWorkerJobID(jobID) || now.IsZero() {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WorkerJob{}, errors.New("worker pool job read transaction could not start")
	}
	defer tx.Rollback()
	active, err := hasActiveWorkerOwner(ctx, tx, ownerSubject, now)
	if err != nil || !active {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	var assignedWorkerID sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT worker_id FROM worker_jobs WHERE owner_subject=? AND job_id=? AND routing_mode='pool'`, ownerSubject, jobID).Scan(&assignedWorkerID); errors.Is(err, sql.ErrNoRows) {
		return WorkerJob{}, ErrWorkerJobUnavailable
	} else if err != nil {
		return WorkerJob{}, errors.New("worker pool assignment could not be read")
	}
	if assignedWorkerID.Valid {
		if err := expireWorkerJobs(ctx, tx, assignedWorkerID.String, now); err != nil {
			return WorkerJob{}, errors.New("expired worker pool lease could not be reconciled")
		}
	}
	job, err := scanWorkerJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at,routing_mode
		FROM worker_jobs WHERE owner_subject=? AND job_id=? AND routing_mode='pool'`, ownerSubject, jobID))
	if errors.Is(err, sql.ErrNoRows) {
		return WorkerJob{}, ErrWorkerJobUnavailable
	}
	if err != nil {
		return WorkerJob{}, errors.New("worker pool job could not be read")
	}
	rows, err := tx.QueryContext(ctx, `SELECT c.worker_id FROM worker_job_candidates c JOIN homeos_workers w ON w.worker_id=c.worker_id
		WHERE c.job_id=? AND w.owner_subject=? ORDER BY c.worker_id`, jobID, ownerSubject)
	if err != nil {
		return WorkerJob{}, errors.New("worker pool candidates could not be read")
	}
	job.CandidateIDs = make([]string, 0, MaxWorkerPoolCandidates)
	for rows.Next() {
		var candidateID string
		if err := rows.Scan(&candidateID); err != nil {
			_ = rows.Close()
			return WorkerJob{}, errors.New("worker pool candidate could not be read")
		}
		job.CandidateIDs = append(job.CandidateIDs, candidateID)
		if len(job.CandidateIDs) > MaxWorkerPoolCandidates {
			_ = rows.Close()
			return WorkerJob{}, errors.New("worker pool candidate limit is corrupt")
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return WorkerJob{}, errors.New("worker pool candidate list could not be read")
	}
	if err := rows.Close(); err != nil {
		return WorkerJob{}, errors.New("worker pool candidate list could not be closed")
	}
	if len(job.CandidateIDs) < 2 {
		return WorkerJob{}, errors.New("stored worker pool candidate set is invalid")
	}
	if err := tx.Commit(); err != nil {
		return WorkerJob{}, errors.New("worker pool job read transaction could not commit")
	}
	job.InputText = ""
	job.LeaseTokenHash = ""
	return job, nil
}

// CancelWorkerJob cancels a queued or leased job only for its owning user.
func (s *Store) CancelWorkerJob(ctx context.Context, ownerSubject, workerID, jobID string, event AuditEvent) error {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(workerID) || !validWorkerJobID(jobID) ||
		!validWorkerJobAudit(event, ownerSubject, jobID, "worker.job.cancel") {
		return ErrWorkerJobUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("worker job cancellation transaction could not start")
	}
	defer tx.Rollback()
	active, err := hasActiveWorkerOwner(ctx, tx, ownerSubject, time.Now().UTC())
	if err != nil || !active {
		return ErrWorkerJobUnavailable
	}
	result, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='cancelled',lease_token_hash='',lease_expires_at='',updated_at=?
		WHERE owner_subject=? AND worker_id=? AND job_id=? AND state IN ('queued','leased')`, timestamp(time.Now().UTC()), ownerSubject, workerID, jobID)
	if err != nil {
		return errors.New("worker job could not be cancelled")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return ErrWorkerJobConflict
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return errors.New("worker job cancellation audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("worker job cancellation could not commit")
	}
	return nil
}

// CancelWorkerPoolJob cancels a queued or leased pool job only for its owner.
func (s *Store) CancelWorkerPoolJob(ctx context.Context, ownerSubject, jobID string, event AuditEvent) error {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validWorkerOwner(ownerSubject) || !validWorkerJobID(jobID) ||
		!validWorkerJobAudit(event, ownerSubject, jobID, "worker.job.pool.cancel") {
		return ErrWorkerJobUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("worker pool cancellation transaction could not start")
	}
	defer tx.Rollback()
	active, err := hasActiveWorkerOwner(ctx, tx, ownerSubject, time.Now().UTC())
	if err != nil || !active {
		return ErrWorkerJobUnavailable
	}
	result, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='cancelled',lease_token_hash='',lease_expires_at='',updated_at=?
		WHERE owner_subject=? AND job_id=? AND routing_mode='pool' AND state IN ('queued','leased')`,
		timestamp(time.Now().UTC()), ownerSubject, jobID)
	if err != nil {
		return errors.New("worker pool job could not be cancelled")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return ErrWorkerJobConflict
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return errors.New("worker pool cancellation audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("worker pool cancellation could not commit")
	}
	return nil
}

// ClaimWorkerJob consumes a signed worker proof nonce, updates last-seen, and
// leases the oldest eligible job in one transaction.
func (s *Store) ClaimWorkerJob(ctx context.Context, workerID, requestID, leaseTokenHash string, now time.Time) (WorkerJob, bool, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validRecoveryDeviceID(workerID) || !workerProofRequestIDPattern.MatchString(requestID) || !validWorkerCodeHash(leaseTokenHash) || now.IsZero() {
		return WorkerJob{}, false, ErrWorkerAuthenticationUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WorkerJob{}, false, errors.New("worker claim transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil || worker.State != "active" || !workerSupportsAnyJob(worker) {
		return WorkerJob{}, false, ErrWorkerAuthenticationUnavailable
	}
	activeOwner, err := hasActiveWorkerOwner(ctx, tx, worker.OwnerSubject, now)
	if err != nil || !activeOwner {
		return WorkerJob{}, false, ErrWorkerAuthenticationUnavailable
	}
	if err := consumeWorkerJobProof(ctx, tx, workerID, requestID, now); err != nil {
		return WorkerJob{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_workers SET last_seen_at=? WHERE worker_id=? AND state='active'`, timestamp(now), workerID); err != nil {
		return WorkerJob{}, false, errors.New("worker last-seen time could not be updated")
	}
	if err := expireWorkerJobs(ctx, tx, workerID, now); err != nil {
		return WorkerJob{}, false, errors.New("expired worker jobs could not be reconciled")
	}
	var currentLeases int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_jobs WHERE worker_id=? AND state='leased'`, workerID).Scan(&currentLeases); err != nil {
		return WorkerJob{}, false, errors.New("worker lease state could not be checked")
	}
	if currentLeases > 0 {
		if err := tx.Commit(); err != nil {
			return WorkerJob{}, false, errors.New("empty worker poll could not commit")
		}
		return WorkerJob{}, false, nil
	}
	var jobID string
	err = tx.QueryRowContext(ctx, `SELECT j.job_id FROM worker_jobs j WHERE j.state='queued' AND
		((j.routing_mode='pinned' AND j.worker_id=?) OR (j.routing_mode='pool' AND EXISTS (
			SELECT 1 FROM worker_job_candidates c JOIN homeos_workers candidate ON candidate.worker_id=c.worker_id
			WHERE c.job_id=j.job_id AND c.worker_id=? AND candidate.owner_subject=j.owner_subject AND candidate.state='active')))
		AND ((j.job_type=? AND ?=1) OR (j.job_type=? AND ?=1) OR (j.job_type=? AND ?=1) OR (j.job_type=? AND ?=1) OR (j.job_type=? AND ?=1))
		ORDER BY j.created_at,j.job_id LIMIT 1`,
		workerID, workerID, WorkerJobWordCountType, boolInt(workerHasCapability(worker, "cpu.word-count")),
		WorkerJobCSVSummaryType, boolInt(workerHasCapability(worker, "data.csv-summary")),
		WorkerJobJSONSummaryType, boolInt(workerHasCapability(worker, "data.json-summary")),
		WorkerJobLogSummaryType, boolInt(workerHasCapability(worker, "data.log-summary")),
		WorkerJobMarkdownHeadingSummaryType, boolInt(workerHasCapability(worker, "data.markdown-heading-summary"))).Scan(&jobID)
	if errors.Is(err, sql.ErrNoRows) {
		if err := tx.Commit(); err != nil {
			return WorkerJob{}, false, errors.New("empty worker poll could not commit")
		}
		return WorkerJob{}, false, nil
	}
	if err != nil {
		return WorkerJob{}, false, errors.New("queued worker job could not be selected")
	}
	expires := now.Add(WorkerJobLeaseDuration)
	updated, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET worker_id=?,state='leased',attempt=attempt+1,lease_token_hash=?,lease_expires_at=?,updated_at=?
		WHERE job_id=? AND state='queued' AND ((routing_mode='pinned' AND worker_id=?) OR (routing_mode='pool' AND EXISTS (
			SELECT 1 FROM worker_job_candidates c JOIN homeos_workers candidate ON candidate.worker_id=c.worker_id
			WHERE c.job_id=worker_jobs.job_id AND c.worker_id=? AND candidate.owner_subject=worker_jobs.owner_subject AND candidate.state='active')))`,
		workerID, leaseTokenHash, timestamp(expires), timestamp(now), jobID, workerID, workerID)
	if err != nil {
		return WorkerJob{}, false, errors.New("worker job lease could not be written")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return WorkerJob{}, false, ErrWorkerJobConflict
	}
	job, err := scanWorkerJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at,routing_mode
		FROM worker_jobs WHERE job_id=?`, jobID))
	if err != nil || job.OwnerSubject != worker.OwnerSubject {
		return WorkerJob{}, false, errors.New("leased worker job could not be read")
	}
	job.LeaseToken = ""
	job.LeaseTokenHash = leaseTokenHash
	job.LeaseExpiresAt = &expires
	if err := tx.Commit(); err != nil {
		return WorkerJob{}, false, errors.New("worker job claim could not commit")
	}
	return job, true, nil
}

// CompleteWorkerJob atomically consumes proof, validates the one-use lease,
// stores a correct result for the submitted text, and appends the audit row.
func (s *Store) CompleteWorkerJob(ctx context.Context, workerID, jobID, requestID, leaseTokenHash string, result WorkerJobResult, now time.Time) error {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validRecoveryDeviceID(workerID) || !validWorkerJobID(jobID) || !workerProofRequestIDPattern.MatchString(requestID) ||
		!validWorkerCodeHash(leaseTokenHash) || now.IsZero() {
		return ErrWorkerAuthenticationUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("worker completion transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil || worker.State != "active" {
		return ErrWorkerAuthenticationUnavailable
	}
	activeOwner, err := hasActiveWorkerOwner(ctx, tx, worker.OwnerSubject, now)
	if err != nil || !activeOwner {
		return ErrWorkerAuthenticationUnavailable
	}
	if err := consumeWorkerJobProof(ctx, tx, workerID, requestID, now); err != nil {
		return err
	}
	job, err := scanWorkerJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at,routing_mode
		FROM worker_jobs WHERE job_id=? AND worker_id=?`, jobID, workerID))
	if err != nil || job.OwnerSubject != worker.OwnerSubject || job.State != "leased" || !workerSupportsJobType(worker, job.Type) || job.LeaseExpiresAt == nil || !job.LeaseExpiresAt.After(now) ||
		!equalLeaseHashes(job.LeaseTokenHash, leaseTokenHash) {
		return ErrWorkerJobUnavailable
	}
	if job.RoutingMode == "pool" {
		var candidateCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_job_candidates WHERE job_id=? AND worker_id=?`, jobID, workerID).Scan(&candidateCount); err != nil || candidateCount != 1 {
			return ErrWorkerJobUnavailable
		}
	}
	expected, computeErr := workerjob.Compute(job.Type, job.InputText)
	if computeErr != nil || !workerjob.EqualResults(result, expected) {
		return ErrWorkerJobConflict
	}
	resultJSON, err := json.Marshal(result)
	if err != nil || len(resultJSON) > MaxWorkerJobResultSize {
		return ErrWorkerJobConflict
	}
	updated, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='succeeded',lease_token_hash='',lease_expires_at='',result_json=?,updated_at=?
		WHERE job_id=? AND worker_id=? AND state='leased' AND lease_token_hash=? AND lease_expires_at>?`,
		string(resultJSON), timestamp(now), jobID, workerID, leaseTokenHash, timestamp(now))
	if err != nil {
		return errors.New("worker job completion could not be stored")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return ErrWorkerJobUnavailable
	}
	event := AuditEvent{RequestID: requestID, ActorSubject: worker.OwnerSubject, DeviceID: workerID,
		Action: "worker.job.complete", Target: jobID, Result: "success"}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return errors.New("worker job completion audit could not be recorded")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_workers SET last_seen_at=? WHERE worker_id=? AND state='active'`, timestamp(now), workerID); err != nil {
		return errors.New("worker last-seen time could not be updated")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("worker job completion could not commit")
	}
	return nil
}

func consumeWorkerJobProof(ctx context.Context, tx *sql.Tx, workerID, requestID string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM worker_proof_nonces WHERE expires_at<=?`, timestamp(now)); err != nil {
		return errors.New("worker replay records could not be pruned")
	}
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_proof_nonces WHERE worker_id=? AND expires_at>?`, workerID, timestamp(now)).Scan(&live); err != nil {
		return errors.New("worker replay records could not be checked")
	}
	if live >= MaxWorkerProofsPerWindow {
		return ErrWorkerProofLimit
	}
	insert, err := tx.ExecContext(ctx, `INSERT INTO worker_proof_nonces(worker_id,request_id,expires_at) VALUES(?,?,?)
		ON CONFLICT(worker_id,request_id) DO NOTHING`, workerID, requestID, timestamp(now.Add(WorkerProofReplayRetention)))
	if err != nil {
		return errors.New("worker replay record could not be stored")
	}
	changed, err := insert.RowsAffected()
	if err != nil {
		return errors.New("worker replay record could not be checked")
	}
	if changed != 1 {
		return ErrWorkerProofReplay
	}
	return nil
}

func expireWorkerJobs(ctx context.Context, tx *sql.Tx, workerID string, now time.Time) error {
	type finalFailure struct {
		jobID string
		owner string
	}
	rows, err := tx.QueryContext(ctx, `SELECT job_id,owner_subject FROM worker_jobs
		WHERE worker_id=? AND state='leased' AND lease_expires_at<=? AND attempt>=? ORDER BY created_at,job_id`,
		workerID, timestamp(now), MaxWorkerJobAttempts)
	if err != nil {
		return err
	}
	var failures []finalFailure
	for rows.Next() {
		var failure finalFailure
		if err := rows.Scan(&failure.jobID, &failure.owner); err != nil {
			rows.Close()
			return err
		}
		failures = append(failures, failure)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='queued',worker_id=CASE WHEN routing_mode='pool' THEN NULL ELSE worker_id END,lease_token_hash='',lease_expires_at='',updated_at=?
		WHERE worker_id=? AND state='leased' AND lease_expires_at<=? AND attempt<?`, timestamp(now), workerID, timestamp(now), MaxWorkerJobAttempts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='failed',lease_token_hash='',lease_expires_at='',updated_at=?
		WHERE worker_id=? AND state='leased' AND lease_expires_at<=? AND attempt>=?`, timestamp(now), workerID, timestamp(now), MaxWorkerJobAttempts); err != nil {
		return err
	}
	for _, failure := range failures {
		if err := insertFailureNotificationTx(ctx, tx, failure.owner, "worker-job-failed", failure.jobID, now); err != nil {
			return err
		}
	}
	return nil
}

type workerJobFailure struct {
	jobID string
	owner string
}

func pauseWorkerJobs(ctx context.Context, tx *sql.Tx, workerID string, now time.Time) error {
	failures, err := readWorkerJobFailures(ctx, tx, `SELECT job_id,owner_subject FROM worker_jobs
		WHERE worker_id=? AND state='leased' AND attempt>=? ORDER BY created_at,job_id`,
		workerID, MaxWorkerJobAttempts)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='queued',worker_id=CASE WHEN routing_mode='pool' THEN NULL ELSE worker_id END,
		lease_token_hash='',lease_expires_at='',updated_at=? WHERE worker_id=? AND state='leased' AND attempt<?`,
		timestamp(now), workerID, MaxWorkerJobAttempts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='failed',lease_token_hash='',lease_expires_at='',updated_at=?
		WHERE worker_id=? AND state='leased' AND attempt>=?`, timestamp(now), workerID, MaxWorkerJobAttempts); err != nil {
		return err
	}
	return insertWorkerJobFailureNotifications(ctx, tx, failures, now)
}

func revokeWorkerJobs(ctx context.Context, tx *sql.Tx, workerID string, now time.Time) error {
	failures, err := readWorkerJobFailures(ctx, tx, `SELECT job_id,owner_subject FROM worker_jobs j
		WHERE j.routing_mode='pool' AND (
			(j.state='leased' AND j.worker_id=? AND (j.attempt>=? OR NOT EXISTS (
				SELECT 1 FROM worker_job_candidates c JOIN homeos_workers candidate ON candidate.worker_id=c.worker_id
				WHERE c.job_id=j.job_id AND candidate.state<>'revoked')))
			OR (j.state='queued' AND NOT EXISTS (
				SELECT 1 FROM worker_job_candidates c JOIN homeos_workers candidate ON candidate.worker_id=c.worker_id
				WHERE c.job_id=j.job_id AND candidate.state<>'revoked')))
		ORDER BY j.created_at,j.job_id`, workerID, MaxWorkerJobAttempts)
	if err != nil {
		return err
	}
	nowValue := timestamp(now)
	if _, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='cancelled',lease_token_hash='',lease_expires_at='',updated_at=?
		WHERE routing_mode='pinned' AND worker_id=? AND state IN ('queued','leased')`, nowValue, workerID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='queued',worker_id=NULL,lease_token_hash='',lease_expires_at='',updated_at=?
		WHERE routing_mode='pool' AND worker_id=? AND state='leased' AND attempt<? AND EXISTS (
			SELECT 1 FROM worker_job_candidates c JOIN homeos_workers candidate ON candidate.worker_id=c.worker_id
			WHERE c.job_id=worker_jobs.job_id AND candidate.state<>'revoked')`, nowValue, workerID, MaxWorkerJobAttempts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='failed',lease_token_hash='',lease_expires_at='',updated_at=?
		WHERE routing_mode='pool' AND worker_id=? AND state='leased'`, nowValue, workerID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE worker_jobs SET state='failed',lease_token_hash='',lease_expires_at='',updated_at=?
		WHERE routing_mode='pool' AND state='queued' AND NOT EXISTS (
			SELECT 1 FROM worker_job_candidates c JOIN homeos_workers candidate ON candidate.worker_id=c.worker_id
			WHERE c.job_id=worker_jobs.job_id AND candidate.state<>'revoked')`, nowValue); err != nil {
		return err
	}
	if err := insertWorkerJobFailureNotifications(ctx, tx, failures, now); err != nil {
		return err
	}
	return nil
}

func readWorkerJobFailures(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]workerJobFailure, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var failures []workerJobFailure
	for rows.Next() {
		var failure workerJobFailure
		if err := rows.Scan(&failure.jobID, &failure.owner); err != nil {
			return nil, err
		}
		failures = append(failures, failure)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return failures, rows.Close()
}

func insertWorkerJobFailureNotifications(ctx context.Context, tx *sql.Tx, failures []workerJobFailure, now time.Time) error {
	for _, failure := range failures {
		if err := insertFailureNotificationTx(ctx, tx, failure.owner, "worker-job-failed", failure.jobID, now); err != nil {
			return err
		}
	}
	return nil
}

func pruneWorkerJobs(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM worker_jobs WHERE state IN ('succeeded','failed','cancelled') AND updated_at<?`,
		timestamp(now.Add(-30*24*time.Hour))); err != nil {
		return err
	}
	return nil
}

func scanWorkerJob(row *sql.Row) (WorkerJob, error) {
	var job WorkerJob
	var workerID sql.NullString
	var leaseExpires, resultJSON, createdAt, updatedAt string
	if err := row.Scan(&job.ID, &job.OwnerSubject, &workerID, &job.Type, &job.InputText, &job.State, &job.Attempt,
		&job.LeaseTokenHash, &leaseExpires, &resultJSON, &createdAt, &updatedAt, &job.RoutingMode); err != nil {
		return WorkerJob{}, err
	}
	if workerID.Valid {
		job.WorkerID = workerID.String
	}
	var err error
	if job.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return WorkerJob{}, errors.New("stored worker job timestamp is invalid")
	}
	if job.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
		return WorkerJob{}, errors.New("stored worker job timestamp is invalid")
	}
	if leaseExpires != "" {
		value, parseErr := parseTimestamp(leaseExpires)
		if parseErr != nil {
			return WorkerJob{}, errors.New("stored worker job lease is invalid")
		}
		job.LeaseExpiresAt = &value
	}
	if resultJSON != "" {
		var result WorkerJobResult
		decoder := json.NewDecoder(bytes.NewBufferString(resultJSON))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&result); err != nil {
			return WorkerJob{}, errors.New("stored worker job result is invalid")
		}
		var extra any
		if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
			return WorkerJob{}, errors.New("stored worker job result has trailing data")
		}
		job.Result = &result
	}
	if !validWorkerJobID(job.ID) || !validWorkerOwner(job.OwnerSubject) ||
		workerjob.ValidateInput(job.Type, job.InputText) != nil ||
		job.Attempt < 0 || job.Attempt > MaxWorkerJobAttempts || !validWorkerJobState(job.State) ||
		job.RoutingMode != "pinned" && job.RoutingMode != "pool" ||
		job.RoutingMode == "pinned" && !validRecoveryDeviceID(job.WorkerID) ||
		job.RoutingMode == "pool" && job.WorkerID != "" && !validRecoveryDeviceID(job.WorkerID) ||
		job.State == "leased" && job.WorkerID == "" {
		return WorkerJob{}, errors.New("stored worker job fields are invalid")
	}
	if job.State == "leased" {
		if job.Attempt < 1 || !validWorkerCodeHash(job.LeaseTokenHash) || job.LeaseExpiresAt == nil || job.Result != nil {
			return WorkerJob{}, errors.New("stored worker lease is inconsistent")
		}
	} else if job.LeaseTokenHash != "" || job.LeaseExpiresAt != nil {
		return WorkerJob{}, errors.New("stored inactive worker lease is inconsistent")
	}
	if job.State == "succeeded" {
		expected, computeErr := workerjob.Compute(job.Type, job.InputText)
		if computeErr != nil || job.Result == nil || !workerjob.EqualResults(*job.Result, expected) {
			return WorkerJob{}, errors.New("stored worker result does not match its input")
		}
	} else if job.Result != nil {
		return WorkerJob{}, errors.New("stored unfinished worker job has a result")
	}
	return job, nil
}

func validWorkerJobID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_') {
			return false
		}
	}
	return true
}

func validWorkerJobState(value string) bool {
	switch value {
	case "queued", "leased", "succeeded", "failed", "cancelled":
		return true
	default:
		return false
	}
}

func validWorkerJobAudit(event AuditEvent, ownerSubject, jobID, action string) bool {
	return strings.TrimSpace(event.RequestID) != "" && event.ActorSubject == ownerSubject && strings.TrimSpace(event.DeviceID) != "" &&
		event.Action == action && event.Target == jobID && event.Result == "success"
}

func equalLeaseHashes(stored, received string) bool {
	storedBytes, storedErr := hex.DecodeString(stored)
	receivedBytes, receivedErr := hex.DecodeString(received)
	return storedErr == nil && receivedErr == nil && len(storedBytes) == sha256.Size && len(receivedBytes) == sha256.Size &&
		subtle.ConstantTimeCompare(storedBytes, receivedBytes) == 1
}

func workerHasCapability(worker Worker, wanted string) bool {
	if worker.Platform != "linux" && worker.Platform != "windows" {
		return false
	}
	for _, capability := range worker.Capabilities {
		if capability == wanted {
			return true
		}
	}
	return false
}

func workerSupportsJobType(worker Worker, jobType string) bool {
	switch jobType {
	case WorkerJobWordCountType:
		return workerHasCapability(worker, "cpu.word-count")
	case WorkerJobCSVSummaryType:
		return workerHasCapability(worker, "data.csv-summary")
	case WorkerJobJSONSummaryType:
		return workerHasCapability(worker, "data.json-summary")
	case WorkerJobLogSummaryType:
		return workerHasCapability(worker, "data.log-summary")
	case WorkerJobMarkdownHeadingSummaryType:
		return workerHasCapability(worker, "data.markdown-heading-summary")
	default:
		return false
	}
}

func workerSupportsAnyJob(worker Worker) bool {
	return workerSupportsJobType(worker, WorkerJobWordCountType) || workerSupportsJobType(worker, WorkerJobCSVSummaryType) ||
		workerSupportsJobType(worker, WorkerJobJSONSummaryType) || workerSupportsJobType(worker, WorkerJobLogSummaryType) ||
		workerSupportsJobType(worker, WorkerJobMarkdownHeadingSummaryType)
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

// HashWorkerLeaseToken returns the lowercase SHA-256 digest persisted by the
// store. The raw token must be returned only to the worker that claimed it.
func HashWorkerLeaseToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}
