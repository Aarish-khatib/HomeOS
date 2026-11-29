package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"homeos/internal/minecraft/profile"
)

const (
	MinecraftClientLaunchExisting      = "minecraft.client.launch-existing"
	MinecraftClientInstallProfile      = "minecraft.client.install-profile"
	MinecraftClientProvisionJava       = "minecraft.client.provision-java"
	MinecraftClientStatusSession       = "minecraft.client.status-session"
	MinecraftClientStopSession         = "minecraft.client.stop-session"
	MinecraftClientBackupProfile       = "minecraft.client.backup-profile"
	MinecraftClientRestoreProfile      = "minecraft.client.restore-profile"
	MaxMinecraftClientJobInputBytes    = 64 << 10
	MaxMinecraftClientJobResultBytes   = 2048
	MinecraftClientJobLeaseDuration    = 2 * time.Minute
	MaxMinecraftClientJobsPerOwner     = 64
	MaxRetainedMinecraftClientJobs     = 10000
	MinecraftClientJobMaxLeaseLifetime = 4 * time.Hour
	MaxMinecraftClientProgressFiles    = 100000
	MaxMinecraftClientProgressBytes    = 8 * 1024 * 1024 * 1024
)

var minecraftAccountIDPattern = regexp.MustCompile(`^[0-9]{1,20}$`)
var minecraftClientBackupIDPattern = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}$`)

type MinecraftClientJob struct {
	ID                string                      `json:"jobId"`
	OwnerSubject      string                      `json:"ownerSubject,omitempty"`
	WorkerID          string                      `json:"workerId"`
	RequestKey        string                      `json:"-"`
	Type              string                      `json:"type"`
	Input             json.RawMessage             `json:"input,omitempty"`
	State             string                      `json:"state"`
	CancelRequested   bool                        `json:"cancelRequested"`
	Attempt           int                         `json:"attempt"`
	LeaseTokenHash    string                      `json:"-"`
	LeaseExpiresAt    *time.Time                  `json:"leaseExpiresAt,omitempty"`
	LeaseStartedAt    *time.Time                  `json:"leaseStartedAt,omitempty"`
	Result            json.RawMessage             `json:"result,omitempty"`
	ErrorCode         string                      `json:"errorCode,omitempty"`
	Progress          *MinecraftClientJobProgress `json:"progress,omitempty"`
	ProgressUpdatedAt *time.Time                  `json:"-"`
	CreatedAt         time.Time                   `json:"createdAt"`
	UpdatedAt         time.Time                   `json:"updatedAt"`
}

type MinecraftClientJobProgress struct {
	Phase          string `json:"phase"`
	CompletedFiles *int64 `json:"completedFiles,omitempty"`
	TotalFiles     *int64 `json:"totalFiles,omitempty"`
	CompletedBytes *int64 `json:"completedBytes,omitempty"`
	TotalBytes     *int64 `json:"totalBytes,omitempty"`
}

type minecraftClientJobInput struct {
	InstanceID        string           `json:"instanceId"`
	AccountID         string           `json:"accountId"`
	SessionMode       string           `json:"sessionMode"`
	ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
	Instance          profile.Instance `json:"instance"`
}

type minecraftClientInstallInput struct {
	InstanceID        string           `json:"instanceId"`
	ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
	Instance          profile.Instance `json:"instance"`
}

type minecraftClientBackupInput struct {
	InstanceID        string           `json:"instanceId"`
	ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
	Instance          profile.Instance `json:"instance"`
}

type minecraftClientRestoreRequestInput struct {
	SourceBackupJobID string           `json:"sourceBackupJobId"`
	InstanceID        string           `json:"instanceId"`
	ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
	Instance          profile.Instance `json:"instance"`
}

type minecraftClientRestoreInput struct {
	SourceBackupJobID string           `json:"sourceBackupJobId"`
	BackupID          string           `json:"backupId"`
	InstanceID        string           `json:"instanceId"`
	ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
	Instance          profile.Instance `json:"instance"`
}

type minecraftClientJavaProvisionResult struct {
	Status           string `json:"status"`
	InstanceID       string `json:"instanceId"`
	JavaMajorVersion int    `json:"javaMajorVersion,omitempty"`
	CompletedAt      string `json:"completedAt,omitempty"`
	ErrorCode        string `json:"errorCode,omitempty"`
}

type minecraftClientSessionInput struct {
	TargetLaunchJobID string           `json:"targetLaunchJobId"`
	InstanceID        string           `json:"instanceId"`
	ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
	Instance          profile.Instance `json:"instance"`
}

type minecraftClientJobResult struct {
	Status            string `json:"status"`
	InstanceID        string `json:"instanceId"`
	JavaMajorVersion  int    `json:"javaMajorVersion,omitempty"`
	SessionMode       string `json:"sessionMode,omitempty"`
	StartedAt         string `json:"startedAt,omitempty"`
	GameVersion       string `json:"gameVersion,omitempty"`
	Loader            string `json:"loader,omitempty"`
	CompletedAt       string `json:"completedAt,omitempty"`
	TargetLaunchJobID string `json:"targetLaunchJobId,omitempty"`
	ObservedAt        string `json:"observedAt,omitempty"`
	ErrorCode         string `json:"errorCode,omitempty"`
	BackupID          string `json:"backupId,omitempty"`
	FileCount         int64  `json:"fileCount,omitempty"`
	TotalBytes        int64  `json:"totalBytes,omitempty"`
}

var minecraftClientJobErrorCodes = map[string]bool{
	"profile_not_installed":       true,
	"profile_metadata_changed":    true,
	"account_missing":             true,
	"offline_identity_unverified": true,
	"unsupported_platform":        true,
	"runtime_unavailable":         true,
	"launch_failed":               true,
	"outcome_uncertain":           true,
	"job_id_conflict":             true,
}

var minecraftClientJavaProvisionErrorCodes = map[string]bool{
	"download_failed": true, "install_conflict": true, "provision_failed": true,
	"unsupported_platform": true, "profile_metadata_changed": true, "runtime_unavailable": true,
	"outcome_uncertain": true, "job_id_conflict": true,
}

var minecraftClientInstallErrorCodes = map[string]bool{
	"install_failed": true, "download_failed": true, "install_conflict": true,
	"install_timeout": true, "runtime_unavailable": true, "unsupported_platform": true,
	"outcome_uncertain": true, "job_id_conflict": true,
}

var minecraftClientSessionErrorCodes = map[string]bool{
	"unsupported_platform": true, "profile_metadata_changed": true, "outcome_uncertain": true, "job_id_conflict": true,
}

var minecraftClientBackupErrorCodes = map[string]bool{
	"backup_failed": true, "backup_limit_reached": true, "backup_invalid": true,
	"profile_already_exists": true, "session_active_or_unknown": true,
	"profile_metadata_changed": true, "unsupported_platform": true, "outcome_uncertain": true,
}

var minecraftClientRestoreErrorCodes = map[string]bool{
	"backup_failed": true, "backup_limit_reached": true, "backup_invalid": true,
	"profile_already_exists": true, "session_active_or_unknown": true,
	"profile_metadata_changed": true, "unsupported_platform": true, "outcome_uncertain": true,
}

// CreateMinecraftClientJob stores a fixed, validated client-launch operation
// and its owner audit event atomically. Replaying the same owner/key/input
// returns the original job without adding a second audit event.
func (s *Store) CreateMinecraftClientJob(ctx context.Context, job MinecraftClientJob, event AuditEvent) (MinecraftClientJob, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	inputJSON, err := validateMinecraftClientJobInputForType(job.Type, job.Input)
	if err != nil || !validWorkerJobID(job.ID) || !validWorkerOwner(job.OwnerSubject) || !validRecoveryDeviceID(job.WorkerID) ||
		(job.Type != MinecraftClientLaunchExisting && job.Type != MinecraftClientInstallProfile && job.Type != MinecraftClientProvisionJava && job.Type != MinecraftClientImportModrinthPack && job.Type != MinecraftClientBackupProfile) ||
		!validWorkerText(job.RequestKey, 128) || strings.TrimSpace(job.RequestKey) != job.RequestKey ||
		job.State != "" && job.State != "queued" || job.Attempt != 0 ||
		job.LeaseTokenHash != "" || job.LeaseExpiresAt != nil || job.Result != nil || job.ErrorCode != "" ||
		!validWorkerJobAudit(event, job.OwnerSubject, job.ID, "minecraft.client.job.create") {
		return MinecraftClientJob{}, errors.New("Minecraft client job fields are invalid")
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, job.WorkerID))
	if err != nil || worker.OwnerSubject != job.OwnerSubject || worker.State != "active" {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	if job.Type == MinecraftClientImportModrinthPack && !workerSupportsMinecraftPackImport(worker) ||
		job.Type != MinecraftClientImportModrinthPack && !workerSupportsMinecraftClient(worker) {
		return MinecraftClientJob{}, ErrWorkerJobIncompatible
	}
	activeOwner, err := hasActiveWorkerOwner(ctx, tx, job.OwnerSubject, now)
	if err != nil || !activeOwner {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	var existing MinecraftClientJob
	existing, err = scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested FROM minecraft_client_jobs WHERE owner_subject=? AND request_key=?`,
		job.OwnerSubject, job.RequestKey))
	if err == nil {
		if existing.WorkerID != job.WorkerID || existing.Type != job.Type || !bytes.Equal(existing.Input, inputJSON) {
			return MinecraftClientJob{}, ErrWorkerJobConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftClientJob{}, errors.New("Minecraft client job replay could not commit")
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return MinecraftClientJob{}, errors.New("Minecraft client idempotency key could not be checked")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_client_jobs WHERE state IN ('succeeded','failed','needs-reconciliation','cancelled') AND updated_at<?`,
		timestamp(now.Add(-30*24*time.Hour))); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job retention could not be applied")
	}
	var activeCount, retainedCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_client_jobs WHERE owner_subject=? AND state IN ('queued','leased')`, job.OwnerSubject).Scan(&activeCount); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client active job limit could not be checked")
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_client_jobs`).Scan(&retainedCount); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job retention limit could not be checked")
	}
	if activeCount >= MaxMinecraftClientJobsPerOwner || retainedCount >= MaxRetainedMinecraftClientJobs {
		return MinecraftClientJob{}, ErrWorkerJobCapacity
	}
	job.State, job.Attempt, job.CreatedAt, job.UpdatedAt = "queued", 0, now, now
	job.Input = inputJSON
	if job.Type == MinecraftClientImportModrinthPack {
		input, _, err := validateMinecraftClientPackImportInput(inputJSON)
		if err != nil || s.validateMinecraftPackImportBinding(ctx, tx, job.OwnerSubject, job.WorkerID, input, now) != nil {
			return MinecraftClientJob{}, ErrWorkerJobUnavailable
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,?,'queued',0,?,?)`, job.ID, job.OwnerSubject, job.WorkerID, job.RequestKey, job.Type, string(inputJSON), timestamp(now), timestamp(now)); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job could not be stored")
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job transaction could not commit")
	}
	return job, nil
}

// CreateMinecraftClientRestoreJob resolves a previously completed backup and
// stores the pinned backup identity in the worker claim in the same transaction
// as the source checks, idempotency decision and audit event.
func (s *Store) CreateMinecraftClientRestoreJob(ctx context.Context, job MinecraftClientJob, sourceBackupJobID string, event AuditEvent) (MinecraftClientJob, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	requestInput, _, err := validateMinecraftClientRestoreRequestInput(job.Input)
	if err != nil || job.Type != MinecraftClientRestoreProfile || !validWorkerJobID(job.ID) || !validWorkerOwner(job.OwnerSubject) ||
		!validRecoveryDeviceID(job.WorkerID) || requestInput.SourceBackupJobID != sourceBackupJobID ||
		!validWorkerText(job.RequestKey, 128) || strings.TrimSpace(job.RequestKey) != job.RequestKey ||
		job.State != "" && job.State != "queued" || job.Attempt != 0 || job.LeaseTokenHash != "" || job.LeaseExpiresAt != nil ||
		job.Result != nil || job.ErrorCode != "" || !validWorkerJobAudit(event, job.OwnerSubject, job.ID, "minecraft.client.job.create") {
		return MinecraftClientJob{}, errors.New("Minecraft client restore job fields are invalid")
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client restore transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, job.WorkerID))
	if err != nil || worker.OwnerSubject != job.OwnerSubject || worker.State != "active" {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	if !workerSupportsMinecraftClient(worker) {
		return MinecraftClientJob{}, ErrWorkerJobIncompatible
	}
	activeOwner, err := hasActiveWorkerOwner(ctx, tx, job.OwnerSubject, now)
	if err != nil || !activeOwner {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	var existing MinecraftClientJob
	existing, err = scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested FROM minecraft_client_jobs WHERE owner_subject=? AND request_key=?`,
		job.OwnerSubject, job.RequestKey))
	if err == nil {
		existingInput, _, validationErr := validateMinecraftClientRestoreInput(existing.Input)
		if existing.WorkerID != job.WorkerID || existing.Type != job.Type || validationErr != nil ||
			existingInput.SourceBackupJobID != sourceBackupJobID || existingInput.InstanceID != requestInput.InstanceID ||
			!existingInput.ExpectedUpdatedAt.Equal(requestInput.ExpectedUpdatedAt) || !profileSnapshotsEqual(existingInput.Instance, requestInput.Instance) {
			return MinecraftClientJob{}, ErrWorkerJobConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftClientJob{}, errors.New("Minecraft client restore replay could not commit")
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return MinecraftClientJob{}, errors.New("Minecraft client restore idempotency key could not be checked")
	}
	var source MinecraftClientJob
	source, err = scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested
		FROM minecraft_client_jobs WHERE job_id=? AND owner_subject=? AND worker_id=?`, sourceBackupJobID, job.OwnerSubject, job.WorkerID))
	if err != nil || source.Type != MinecraftClientBackupProfile || source.State != "succeeded" || source.Result == nil {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	sourceInput, _, inputErr := validateMinecraftClientBackupInput(source.Input)
	sourceResult, _, resultErr := validateMinecraftClientJobResultForType(source.Type, source.Input, source.Result)
	if inputErr != nil || resultErr != nil || sourceInput.InstanceID != requestInput.InstanceID ||
		!sourceInput.ExpectedUpdatedAt.Equal(requestInput.ExpectedUpdatedAt) || !profileSnapshotsEqual(sourceInput.Instance, requestInput.Instance) ||
		!minecraftClientBackupIDPattern.MatchString(sourceResult.BackupID) {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	workerInput, err := json.Marshal(minecraftClientRestoreInput{SourceBackupJobID: sourceBackupJobID, BackupID: sourceResult.BackupID,
		InstanceID: requestInput.InstanceID, ExpectedUpdatedAt: requestInput.ExpectedUpdatedAt, Instance: requestInput.Instance})
	if err != nil || len(workerInput) > MaxMinecraftClientJobInputBytes {
		return MinecraftClientJob{}, errors.New("Minecraft client restore input could not be prepared")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_client_jobs WHERE state IN ('succeeded','failed','needs-reconciliation','cancelled') AND updated_at<?`, timestamp(now.Add(-30*24*time.Hour))); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job retention could not be applied")
	}
	var activeCount, retainedCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_client_jobs WHERE owner_subject=? AND state IN ('queued','leased')`, job.OwnerSubject).Scan(&activeCount); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client active job limit could not be checked")
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_client_jobs`).Scan(&retainedCount); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job retention limit could not be checked")
	}
	if activeCount >= MaxMinecraftClientJobsPerOwner || retainedCount >= MaxRetainedMinecraftClientJobs {
		return MinecraftClientJob{}, ErrWorkerJobCapacity
	}
	job.State, job.Attempt, job.CreatedAt, job.UpdatedAt, job.Input = "queued", 0, now, now, workerInput
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,?,'queued',0,?,?)`, job.ID, job.OwnerSubject, job.WorkerID, job.RequestKey, job.Type, string(workerInput), timestamp(now), timestamp(now)); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client restore job could not be stored")
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client restore audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client restore transaction could not commit")
	}
	return job, nil
}

// CreateMinecraftClientSessionControlJob binds a status/stop job to the exact
// successfully launched profile and worker recorded by the source launch job.
func (s *Store) CreateMinecraftClientSessionControlJob(ctx context.Context, ownerSubject, workerID, launchJobID, jobID, requestKey, jobType string, event AuditEvent) (MinecraftClientJob, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(workerID) || !validWorkerJobID(launchJobID) || !validWorkerJobID(jobID) ||
		!validWorkerText(requestKey, 128) || strings.TrimSpace(requestKey) != requestKey ||
		(jobType != MinecraftClientStatusSession && jobType != MinecraftClientStopSession) ||
		!validWorkerJobAudit(event, ownerSubject, jobID, "minecraft.client.job.create") {
		return MinecraftClientJob{}, errors.New("Minecraft client session job fields are invalid")
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client session job transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil || worker.OwnerSubject != ownerSubject || worker.State != "active" {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	if !workerSupportsMinecraftClient(worker) {
		return MinecraftClientJob{}, ErrWorkerJobIncompatible
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, ownerSubject, now); err != nil || !active {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	launch, err := scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested
		FROM minecraft_client_jobs WHERE owner_subject=? AND worker_id=? AND job_id=?`, ownerSubject, workerID, launchJobID))
	if err != nil || launch.Type != MinecraftClientLaunchExisting || launch.State != "succeeded" {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	launchResult, _, err := validateMinecraftClientJobResultForType(launch.Type, launch.Input, launch.Result)
	if err != nil || launchResult.Status != "started" {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	launchInput, _, err := validateMinecraftClientJobInput(launch.Input)
	if err != nil {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	controlInput := minecraftClientSessionInput{TargetLaunchJobID: launchJobID, InstanceID: launchInput.InstanceID,
		ExpectedUpdatedAt: launchInput.ExpectedUpdatedAt, Instance: launchInput.Instance}
	controlInputJSON, err := json.Marshal(controlInput)
	if err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client session input could not be encoded")
	}
	_, inputJSON, err := validateMinecraftClientSessionInput(jobType, controlInputJSON)
	if err != nil {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	var existing MinecraftClientJob
	existing, err = scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested FROM minecraft_client_jobs WHERE owner_subject=? AND request_key=?`, ownerSubject, requestKey))
	if err == nil {
		if existing.WorkerID != workerID || existing.Type != jobType || !bytes.Equal(existing.Input, inputJSON) {
			return MinecraftClientJob{}, ErrWorkerJobConflict
		}
		if err := tx.Commit(); err != nil {
			return MinecraftClientJob{}, errors.New("Minecraft client session replay could not commit")
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return MinecraftClientJob{}, errors.New("Minecraft client session idempotency key could not be checked")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_client_jobs WHERE state IN ('succeeded','failed','needs-reconciliation','cancelled') AND updated_at<?`, timestamp(now.Add(-30*24*time.Hour))); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job retention could not be applied")
	}
	var activeCount, retainedCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_client_jobs WHERE owner_subject=? AND state IN ('queued','leased')`, ownerSubject).Scan(&activeCount); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client active job limit could not be checked")
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_client_jobs`).Scan(&retainedCount); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job retention limit could not be checked")
	}
	if activeCount >= MaxMinecraftClientJobsPerOwner || retainedCount >= MaxRetainedMinecraftClientJobs {
		return MinecraftClientJob{}, ErrWorkerJobCapacity
	}
	job := MinecraftClientJob{ID: jobID, OwnerSubject: ownerSubject, WorkerID: workerID, RequestKey: requestKey,
		Type: jobType, Input: inputJSON, State: "queued", CreatedAt: now, UpdatedAt: now}
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,created_at,updated_at)
		VALUES(?,?,?,?,?,?,'queued',0,?,?)`, job.ID, job.OwnerSubject, job.WorkerID, job.RequestKey, job.Type, string(job.Input), timestamp(now), timestamp(now)); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client session job could not be stored")
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client session audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client session job transaction could not commit")
	}
	return job, nil
}

// GetMinecraftClientJob reconciles this owner's expired lease and returns a
// status-safe row. The input snapshot is withheld from owner status reads.
func (s *Store) GetMinecraftClientJob(ctx context.Context, ownerSubject, jobID string) (MinecraftClientJob, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validWorkerOwner(ownerSubject) || !validWorkerJobID(jobID) {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job read transaction could not start")
	}
	defer tx.Rollback()
	if active, err := hasActiveWorkerOwner(ctx, tx, ownerSubject, now); err != nil || !active {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	var workerID string
	if err := tx.QueryRowContext(ctx, `SELECT worker_id FROM minecraft_client_jobs WHERE owner_subject=? AND job_id=?`, ownerSubject, jobID).Scan(&workerID); errors.Is(err, sql.ErrNoRows) {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	} else if err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job owner could not be checked")
	}
	if err := expireMinecraftClientJobs(ctx, tx, workerID, jobID, now); err != nil {
		return MinecraftClientJob{}, errors.New("expired Minecraft client lease could not be reconciled")
	}
	job, err := scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested FROM minecraft_client_jobs WHERE owner_subject=? AND job_id=?`, ownerSubject, jobID))
	if errors.Is(err, sql.ErrNoRows) {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	if err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job could not be read")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client job read transaction could not commit")
	}
	job.Input = nil
	job.LeaseTokenHash = ""
	job.RequestKey = ""
	job.OwnerSubject = ""
	return job, nil
}

// GetMinecraftClientJobForWorker returns the full immutable input snapshot
// only while the selected worker holds the live lease token for the job.
func (s *Store) GetMinecraftClientJobForWorker(ctx context.Context, workerID, jobID, proofRequestID, leaseTokenHash string, now time.Time) (MinecraftClientJob, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validRecoveryDeviceID(workerID) || !validWorkerJobID(jobID) || !workerProofRequestIDPattern.MatchString(proofRequestID) ||
		!validWorkerCodeHash(leaseTokenHash) || now.IsZero() {
		return MinecraftClientJob{}, ErrWorkerAuthenticationUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client worker job read transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil || worker.State != "active" || !workerSupportsMinecraftClient(worker) {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, worker.OwnerSubject, now); err != nil || !active {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	if err := consumeWorkerJobProof(ctx, tx, workerID, proofRequestID, now); err != nil {
		return MinecraftClientJob{}, err
	}
	job, err := scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested
		FROM minecraft_client_jobs WHERE job_id=? AND worker_id=?`, jobID, workerID))
	if err != nil || job.OwnerSubject != worker.OwnerSubject || job.State != "leased" || job.LeaseExpiresAt == nil ||
		!job.LeaseExpiresAt.After(now) || !equalLeaseHashes(job.LeaseTokenHash, leaseTokenHash) {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	if job.Type == MinecraftClientImportModrinthPack && !workerSupportsMinecraftPackImport(worker) {
		return MinecraftClientJob{}, ErrWorkerJobUnavailable
	}
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_workers SET last_seen_at=? WHERE worker_id=? AND state='active'`, timestamp(now), workerID); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client worker activity could not be stored")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftClientJob{}, errors.New("Minecraft client worker job read transaction could not commit")
	}
	return job, nil
}

// ClaimMinecraftClientJob consumes the worker proof nonce and grants a
// two-minute, single-active lease to the oldest compatible launch job.
func (s *Store) ClaimMinecraftClientJob(ctx context.Context, workerID, requestID, leaseTokenHash string, now time.Time) (MinecraftClientJob, bool, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validRecoveryDeviceID(workerID) || !workerProofRequestIDPattern.MatchString(requestID) || !validWorkerCodeHash(leaseTokenHash) || now.IsZero() {
		return MinecraftClientJob{}, false, ErrWorkerAuthenticationUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftClientJob{}, false, errors.New("Minecraft client claim transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil || worker.State != "active" || !workerSupportsMinecraftClient(worker) {
		return MinecraftClientJob{}, false, ErrWorkerAuthenticationUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, worker.OwnerSubject, now); err != nil || !active {
		return MinecraftClientJob{}, false, ErrWorkerAuthenticationUnavailable
	}
	if err := consumeWorkerJobProof(ctx, tx, workerID, requestID, now); err != nil {
		return MinecraftClientJob{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_workers SET last_seen_at=? WHERE worker_id=? AND state='active'`, timestamp(now), workerID); err != nil {
		return MinecraftClientJob{}, false, errors.New("worker last-seen time could not be updated")
	}
	if err := expireMinecraftClientJobs(ctx, tx, workerID, "", now); err != nil {
		return MinecraftClientJob{}, false, errors.New("expired Minecraft client leases could not be reconciled")
	}
	var currentLeases int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_client_jobs WHERE worker_id=? AND state='leased'`, workerID).Scan(&currentLeases); err != nil {
		return MinecraftClientJob{}, false, errors.New("Minecraft client lease state could not be checked")
	}
	if currentLeases > 0 {
		if err := tx.Commit(); err != nil {
			return MinecraftClientJob{}, false, errors.New("empty Minecraft client poll could not commit")
		}
		return MinecraftClientJob{}, false, nil
	}
	var jobID string
	packImportCapable := workerSupportsMinecraftPackImport(worker)
	err = tx.QueryRowContext(ctx, `SELECT job_id FROM minecraft_client_jobs WHERE worker_id=? AND state='queued'
		AND (job_type<>? OR ?=1) ORDER BY created_at,job_id LIMIT 1`, workerID, MinecraftClientImportModrinthPack, packImportCapable).Scan(&jobID)
	if errors.Is(err, sql.ErrNoRows) {
		if err := tx.Commit(); err != nil {
			return MinecraftClientJob{}, false, errors.New("empty Minecraft client poll could not commit")
		}
		return MinecraftClientJob{}, false, nil
	}
	if err != nil {
		return MinecraftClientJob{}, false, errors.New("queued Minecraft client job could not be selected")
	}
	expires := now.Add(MinecraftClientJobLeaseDuration)
	updated, err := tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='leased',attempt=attempt+1,lease_token_hash=?,lease_expires_at=?,lease_started_at=?,updated_at=?
		WHERE job_id=? AND worker_id=? AND state='queued' AND attempt<?`, leaseTokenHash, timestamp(expires), timestamp(now), timestamp(now), jobID, workerID, MaxWorkerJobAttempts)
	if err != nil {
		return MinecraftClientJob{}, false, errors.New("Minecraft client lease could not be written")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftClientJob{}, false, ErrWorkerJobConflict
	}
	job, err := scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested FROM minecraft_client_jobs WHERE job_id=?`, jobID))
	if err != nil || job.OwnerSubject != worker.OwnerSubject {
		return MinecraftClientJob{}, false, errors.New("leased Minecraft client job could not be read")
	}
	if job.Type == MinecraftClientImportModrinthPack && !workerSupportsMinecraftPackImport(worker) {
		return MinecraftClientJob{}, false, ErrWorkerJobIncompatible
	}
	job.LeaseTokenHash, job.LeaseExpiresAt, job.LeaseStartedAt = leaseTokenHash, &expires, &now
	if err := tx.Commit(); err != nil {
		return MinecraftClientJob{}, false, errors.New("Minecraft client claim could not commit")
	}
	return job, true, nil
}

// ExtendMinecraftClientJobLease consumes a fresh worker proof and extends the
// current lease by at most two minutes, bounded by four hours from claim.
func (s *Store) ExtendMinecraftClientJobLease(ctx context.Context, workerID, jobID, requestID, leaseTokenHash string, now time.Time) (time.Time, bool, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validRecoveryDeviceID(workerID) || !validWorkerJobID(jobID) || !workerProofRequestIDPattern.MatchString(requestID) ||
		!validWorkerCodeHash(leaseTokenHash) || now.IsZero() {
		return time.Time{}, false, ErrWorkerAuthenticationUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return time.Time{}, false, errors.New("Minecraft client lease renewal transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil || worker.State != "active" || !workerSupportsMinecraftClient(worker) {
		return time.Time{}, false, ErrWorkerAuthenticationUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, worker.OwnerSubject, now); err != nil || !active {
		return time.Time{}, false, ErrWorkerAuthenticationUnavailable
	}
	if err := consumeWorkerJobProof(ctx, tx, workerID, requestID, now); err != nil {
		return time.Time{}, false, err
	}
	job, err := scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested
		FROM minecraft_client_jobs WHERE job_id=? AND worker_id=?`, jobID, workerID))
	if err != nil || job.OwnerSubject != worker.OwnerSubject || job.State != "leased" || job.LeaseExpiresAt == nil ||
		job.LeaseStartedAt == nil || now.Before(*job.LeaseStartedAt) || !job.LeaseExpiresAt.After(now) || !equalLeaseHashes(job.LeaseTokenHash, leaseTokenHash) {
		return time.Time{}, false, ErrWorkerJobUnavailable
	}
	if job.Type == MinecraftClientImportModrinthPack && !workerSupportsMinecraftPackImport(worker) {
		return time.Time{}, false, ErrWorkerAuthenticationUnavailable
	}
	if job.CancelRequested {
		if _, err := tx.ExecContext(ctx, `UPDATE homeos_workers SET last_seen_at=? WHERE worker_id=? AND state='active'`, timestamp(now), workerID); err != nil {
			return time.Time{}, false, errors.New("worker last-seen time could not be updated")
		}
		if err := tx.Commit(); err != nil {
			return time.Time{}, false, errors.New("Minecraft client cancellation check could not commit")
		}
		return *job.LeaseExpiresAt, true, nil
	}
	deadline := job.LeaseStartedAt.Add(MinecraftClientJobMaxLeaseLifetime)
	expires := now.Add(MinecraftClientJobLeaseDuration)
	if expires.After(deadline) {
		expires = deadline
	}
	if !expires.After(now) {
		return time.Time{}, false, ErrWorkerJobUnavailable
	}
	updated, err := tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET lease_expires_at=?,updated_at=?
		WHERE job_id=? AND worker_id=? AND state='leased' AND lease_token_hash=? AND lease_expires_at>? AND lease_started_at=?`,
		timestamp(expires), timestamp(now), jobID, workerID, leaseTokenHash, timestamp(now), timestamp(*job.LeaseStartedAt))
	if err != nil {
		return time.Time{}, false, errors.New("Minecraft client lease renewal could not be stored")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return time.Time{}, false, ErrWorkerJobUnavailable
	}
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_workers SET last_seen_at=? WHERE worker_id=? AND state='active'`, timestamp(now), workerID); err != nil {
		return time.Time{}, false, errors.New("worker last-seen time could not be updated")
	}
	if err := tx.Commit(); err != nil {
		return time.Time{}, false, errors.New("Minecraft client lease renewal could not commit")
	}
	return expires, false, nil
}

// UpdateMinecraftClientJobProgress stores a bounded owner-visible snapshot for
// the current worker lease. Progress never changes job timestamps or lease expiry.
func (s *Store) UpdateMinecraftClientJobProgress(ctx context.Context, workerID, jobID, requestID, leaseTokenHash string, progress MinecraftClientJobProgress, now time.Time) error {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validRecoveryDeviceID(workerID) || !validWorkerJobID(jobID) || !workerProofRequestIDPattern.MatchString(requestID) ||
		!validWorkerCodeHash(leaseTokenHash) || now.IsZero() {
		return ErrWorkerAuthenticationUnavailable
	}
	progressJSON, err := json.Marshal(progress)
	if err != nil {
		return ErrWorkerJobConflict
	}
	_, canonical, err := validateMinecraftClientJobProgress(progressJSON)
	if err != nil {
		return ErrWorkerJobConflict
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("Minecraft client progress transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil || worker.State != "active" || !workerSupportsMinecraftClient(worker) {
		return ErrWorkerAuthenticationUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, worker.OwnerSubject, now); err != nil || !active {
		return ErrWorkerAuthenticationUnavailable
	}
	if err := consumeWorkerJobProof(ctx, tx, workerID, requestID, now); err != nil {
		return err
	}
	var ownerSubject, jobType, state, storedHash, expiresAt, startedAt, priorProgressAt string
	err = tx.QueryRowContext(ctx, `SELECT owner_subject,job_type,state,lease_token_hash,lease_expires_at,lease_started_at,progress_updated_at
		FROM minecraft_client_jobs WHERE job_id=? AND worker_id=?`, jobID, workerID).Scan(&ownerSubject, &jobType, &state, &storedHash, &expiresAt, &startedAt, &priorProgressAt)
	if err != nil || ownerSubject != worker.OwnerSubject || (jobType != MinecraftClientInstallProfile && jobType != MinecraftClientProvisionJava && jobType != MinecraftClientImportModrinthPack) || state != "leased" || !equalLeaseHashes(storedHash, leaseTokenHash) {
		return ErrWorkerJobUnavailable
	}
	if jobType == MinecraftClientImportModrinthPack && !workerSupportsMinecraftPackImport(worker) {
		return ErrWorkerAuthenticationUnavailable
	}
	expires, err := parseTimestamp(expiresAt)
	if err != nil || !expires.After(now) {
		return ErrWorkerJobUnavailable
	}
	started, err := parseTimestamp(startedAt)
	if err != nil || started.After(now) {
		return ErrWorkerJobUnavailable
	}
	if priorProgressAt != "" {
		prior, err := parseTimestamp(priorProgressAt)
		if err != nil || now.Before(prior.Add(time.Second)) {
			return ErrWorkerJobProgressRateLimit
		}
	}
	updated, err := tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET progress_json=?,progress_updated_at=?
		WHERE job_id=? AND worker_id=? AND owner_subject=? AND job_type=? AND state='leased' AND lease_token_hash=? AND lease_expires_at>? AND lease_started_at=?`,
		string(canonical), timestamp(now), jobID, workerID, worker.OwnerSubject, jobType, leaseTokenHash, timestamp(now), timestamp(started))
	if err != nil {
		return errors.New("Minecraft client progress could not be stored")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return ErrWorkerJobUnavailable
	}
	if err := tx.Commit(); err != nil {
		return errors.New("Minecraft client progress could not commit")
	}
	return nil
}

// CompleteMinecraftClientJob consumes the signed request proof and lease and
// atomically writes the strict terminal result and its audit event.
func (s *Store) CompleteMinecraftClientJob(ctx context.Context, workerID, jobID, requestID, leaseTokenHash string, result json.RawMessage, now time.Time, event AuditEvent) error {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validRecoveryDeviceID(workerID) || !validWorkerJobID(jobID) || !workerProofRequestIDPattern.MatchString(requestID) ||
		!validWorkerCodeHash(leaseTokenHash) || now.IsZero() {
		return ErrWorkerAuthenticationUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("Minecraft client completion transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, workerID))
	if err != nil || worker.State != "active" || !workerSupportsMinecraftClient(worker) {
		return ErrWorkerAuthenticationUnavailable
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, worker.OwnerSubject, now); err != nil || !active {
		return ErrWorkerAuthenticationUnavailable
	}
	if err := consumeWorkerJobProof(ctx, tx, workerID, requestID, now); err != nil {
		return err
	}
	job, err := scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested FROM minecraft_client_jobs WHERE job_id=? AND worker_id=?`, jobID, workerID))
	if err != nil || job.OwnerSubject != worker.OwnerSubject || job.State != "leased" ||
		job.LeaseExpiresAt == nil || !job.LeaseExpiresAt.After(now) || !equalLeaseHashes(job.LeaseTokenHash, leaseTokenHash) {
		return ErrWorkerJobUnavailable
	}
	if job.Type == MinecraftClientImportModrinthPack && !workerSupportsMinecraftPackImport(worker) {
		return ErrWorkerAuthenticationUnavailable
	}
	if _, err := validateMinecraftClientJobInputForType(job.Type, job.Input); err != nil {
		return errors.New("stored Minecraft client job input is invalid")
	}
	validatedResult, resultJSON, err := validateMinecraftClientJobResultForType(job.Type, job.Input, result)
	if err != nil {
		return ErrWorkerJobConflict
	}
	if validatedResult.Status == "cancelled" && (!job.CancelRequested ||
		(job.Type != MinecraftClientInstallProfile && job.Type != MinecraftClientProvisionJava && job.Type != MinecraftClientImportModrinthPack)) {
		return ErrWorkerJobConflict
	}
	state := "succeeded"
	if validatedResult.Status == "failed" {
		state = "failed"
	} else if validatedResult.Status == "needs-reconciliation" {
		state = "needs-reconciliation"
	} else if validatedResult.Status == "cancelled" {
		state = "cancelled"
		resultJSON = nil // The schema intentionally stores no result for cancelled jobs.
	}
	if !validWorkerJobAudit(event, worker.OwnerSubject, jobID, "minecraft.client.job.complete") || event.RequestID != requestID || event.DeviceID != workerID {
		return errors.New("Minecraft client completion audit fields are invalid")
	}
	updated, err := tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state=?,lease_token_hash='',lease_expires_at='',lease_started_at='',result_json=?,error_code=?,updated_at=?
		WHERE job_id=? AND worker_id=? AND state='leased' AND lease_token_hash=? AND lease_expires_at>?`,
		state, string(resultJSON), validatedResult.ErrorCode, timestamp(now), jobID, workerID, leaseTokenHash, timestamp(now))
	if err != nil {
		return errors.New("Minecraft client completion could not be stored")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return ErrWorkerJobUnavailable
	}
	if state == "failed" {
		if err := insertFailureNotificationTx(ctx, tx, job.OwnerSubject, "minecraft-client-job-failed", jobID, now); err != nil {
			return errors.New("Minecraft client failure notification could not be stored")
		}
	} else if state == "needs-reconciliation" {
		if err := insertFailureNotificationTx(ctx, tx, job.OwnerSubject, "minecraft-client-job-reconciliation", jobID, now); err != nil {
			return errors.New("Minecraft client reconciliation notification could not be stored")
		}
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return errors.New("Minecraft client completion audit could not be recorded")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE homeos_workers SET last_seen_at=? WHERE worker_id=? AND state='active'`, timestamp(now), workerID); err != nil {
		return errors.New("worker last-seen time could not be updated")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("Minecraft client completion could not commit")
	}
	return nil
}

// CancelMinecraftClientJob cancels only queued work owned by the caller.
func (s *Store) CancelMinecraftClientJob(ctx context.Context, ownerSubject, workerID, jobID string, event AuditEvent) (string, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(workerID) || !validWorkerJobID(jobID) ||
		!validWorkerJobAudit(event, ownerSubject, jobID, "minecraft.client.job.cancel") {
		return "", ErrWorkerJobUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", errors.New("Minecraft client cancellation transaction could not start")
	}
	defer tx.Rollback()
	if active, err := hasActiveWorkerOwner(ctx, tx, ownerSubject, time.Now().UTC()); err != nil || !active {
		return "", ErrWorkerJobUnavailable
	}
	job, err := scanMinecraftClientJob(tx.QueryRowContext(ctx, `SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,
		lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at,progress_json,progress_updated_at,cancel_requested
		FROM minecraft_client_jobs WHERE owner_subject=? AND worker_id=? AND job_id=?`, ownerSubject, workerID, jobID))
	if err != nil {
		return "", ErrWorkerJobUnavailable
	}
	state := ""
	switch job.State {
	case "queued":
		_, err = tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='cancelled',lease_started_at='',updated_at=?
			WHERE owner_subject=? AND worker_id=? AND job_id=? AND state='queued'`, timestamp(time.Now().UTC()), ownerSubject, workerID, jobID)
		state = "cancelled"
	case "leased":
		if job.Type != MinecraftClientInstallProfile && job.Type != MinecraftClientProvisionJava && job.Type != MinecraftClientImportModrinthPack {
			return "", ErrWorkerJobConflict
		}
		if !job.CancelRequested {
			_, err = tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET cancel_requested=1,updated_at=?
				WHERE owner_subject=? AND worker_id=? AND job_id=? AND state='leased' AND cancel_requested=0`, timestamp(time.Now().UTC()), ownerSubject, workerID, jobID)
		}
		state = "cancel-requested"
	case "cancelled":
		// Cancellation is idempotent after the terminal state is recorded.
		state = "cancelled"
	default:
		return "", ErrWorkerJobConflict
	}
	if err != nil {
		return "", errors.New("Minecraft client job cancellation state could not be stored")
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return "", errors.New("Minecraft client cancellation audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return "", errors.New("Minecraft client cancellation could not commit")
	}
	return state, nil
}

func expireMinecraftClientJobs(ctx context.Context, tx *sql.Tx, workerID, jobID string, now time.Time) error {
	where, args := "worker_id=?", []any{workerID}
	if jobID != "" {
		where += " AND job_id=?"
		args = append(args, jobID)
	}
	// A cancellation request that outlives its lease has no worker cleanup
	// acknowledgement. Hold it for reconciliation rather than silently retrying
	// an operation whose local outcome is unknown.
	uncertainArgs := append(append([]any(nil), args...), MinecraftClientRestoreProfile, timestamp(now))
	rows, err := tx.QueryContext(ctx, `SELECT job_id,owner_subject,job_type,input_json FROM minecraft_client_jobs WHERE `+where+` AND state='leased' AND (cancel_requested=1 OR job_type=?) AND lease_expires_at<=?`, uncertainArgs...)
	if err != nil {
		return err
	}
	type expiredJob struct{ id, owner, jobType, input string }
	var uncertain []expiredJob
	for rows.Next() {
		var item expiredJob
		if err := rows.Scan(&item.id, &item.owner, &item.jobType, &item.input); err != nil {
			rows.Close()
			return err
		}
		uncertain = append(uncertain, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, item := range uncertain {
		resultJSON, err := minecraftClientJobReconciliationResult(item.jobType, json.RawMessage(item.input), now)
		if err != nil {
			return err
		}
		updated, err := tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='needs-reconciliation',lease_token_hash='',lease_expires_at='',lease_started_at='',result_json=?,error_code='outcome_uncertain',updated_at=?
			WHERE job_id=? AND state='leased' AND (cancel_requested=1 OR job_type=?) AND lease_expires_at<=?`, string(resultJSON), timestamp(now), item.id, MinecraftClientRestoreProfile, timestamp(now))
		if err != nil {
			return err
		}
		changed, err := updated.RowsAffected()
		if err != nil || changed != 1 {
			return errors.New("expired Minecraft client lease changed during reconciliation")
		}
		if err := insertFailureNotificationTx(ctx, tx, item.owner, "minecraft-client-job-reconciliation", item.id, now); err != nil {
			return errors.New("Minecraft client lease reconciliation notification could not be stored")
		}
	}
	requeueArgs := append([]any{timestamp(now)}, args...)
	requeueArgs = append(requeueArgs, timestamp(now), MaxWorkerJobAttempts)
	requeueArgs = append(requeueArgs[:len(requeueArgs)-2], append([]any{MinecraftClientRestoreProfile}, requeueArgs[len(requeueArgs)-2:]...)...)
	if _, err := tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='queued',lease_token_hash='',lease_expires_at='',lease_started_at='',updated_at=? WHERE `+where+` AND state='leased' AND cancel_requested=0 AND job_type<>? AND lease_expires_at<=? AND attempt<?`, requeueArgs...); err != nil {
		return err
	}
	queryArgs := append(append([]any(nil), args...), MinecraftClientRestoreProfile, timestamp(now), MaxWorkerJobAttempts)
	rows, err = tx.QueryContext(ctx, `SELECT job_id,owner_subject,job_type,input_json FROM minecraft_client_jobs WHERE `+where+` AND state='leased' AND cancel_requested=0 AND job_type<>? AND lease_expires_at<=? AND attempt>=?`, queryArgs...)
	if err != nil {
		return err
	}
	var expired []expiredJob
	for rows.Next() {
		var item expiredJob
		if err := rows.Scan(&item.id, &item.owner, &item.jobType, &item.input); err != nil {
			rows.Close()
			return err
		}
		expired = append(expired, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, item := range expired {
		resultJSON, err := minecraftClientJobReconciliationResult(item.jobType, json.RawMessage(item.input), now)
		if err != nil {
			return err
		}
		updated, err := tx.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='needs-reconciliation',lease_token_hash='',lease_expires_at='',lease_started_at='',result_json=?,error_code='outcome_uncertain',updated_at=?
			WHERE job_id=? AND state='leased' AND lease_expires_at<=? AND attempt>=?`, string(resultJSON), timestamp(now), item.id, timestamp(now), MaxWorkerJobAttempts)
		if err != nil {
			return err
		}
		changed, err := updated.RowsAffected()
		if err != nil || changed != 1 {
			return errors.New("exhausted Minecraft client lease changed during reconciliation")
		}
		if err := insertFailureNotificationTx(ctx, tx, item.owner, "minecraft-client-job-reconciliation", item.id, now); err != nil {
			return errors.New("Minecraft client lease reconciliation notification could not be stored")
		}
	}
	return nil
}

func minecraftClientJobReconciliationResult(jobType string, rawInput json.RawMessage, now time.Time) (json.RawMessage, error) {
	switch jobType {
	case MinecraftClientLaunchExisting:
		input, _, err := validateMinecraftClientJobInput(rawInput)
		if err != nil {
			return nil, err
		}
		return json.Marshal(minecraftClientJobResult{Status: "needs-reconciliation", InstanceID: input.InstanceID,
			SessionMode: input.SessionMode, ErrorCode: "outcome_uncertain"})
	case MinecraftClientInstallProfile:
		input, _, err := validateMinecraftClientInstallInput(rawInput)
		if err != nil {
			return nil, err
		}
		return json.Marshal(minecraftClientJobResult{Status: "needs-reconciliation", InstanceID: input.InstanceID, ErrorCode: "outcome_uncertain"})
	case MinecraftClientProvisionJava:
		input, _, err := validateMinecraftClientJavaProvisionInput(rawInput)
		if err != nil {
			return nil, err
		}
		return json.Marshal(minecraftClientJavaProvisionResult{Status: "needs-reconciliation", InstanceID: input.InstanceID, ErrorCode: "outcome_uncertain"})
	case MinecraftClientStatusSession, MinecraftClientStopSession:
		input, _, err := validateMinecraftClientSessionInput(jobType, rawInput)
		if err != nil {
			return nil, err
		}
		result := minecraftClientJobResult{TargetLaunchJobID: input.TargetLaunchJobID, InstanceID: input.InstanceID,
			Status: "needs-reconciliation", ErrorCode: "outcome_uncertain"}
		return json.Marshal(result)
	case MinecraftClientImportModrinthPack:
		input, _, err := validateMinecraftClientPackImportInput(rawInput)
		if err != nil {
			return nil, err
		}
		return json.Marshal(minecraftClientPackImportResult{Status: "needs-reconciliation", InstanceID: input.InstanceID,
			ArchiveSHA256: input.ArchiveSHA256, ReportID: input.ReportID, SelectionSHA256: input.SelectionSHA256, ErrorCode: "outcome_uncertain"})
	case MinecraftClientBackupProfile:
		input, _, err := validateMinecraftClientBackupInput(rawInput)
		if err != nil {
			return nil, err
		}
		return json.Marshal(minecraftClientJobResult{Status: "needs-reconciliation", InstanceID: input.InstanceID, ErrorCode: "outcome_uncertain"})
	case MinecraftClientRestoreProfile:
		input, _, err := validateMinecraftClientRestoreInput(rawInput)
		if err != nil {
			return nil, err
		}
		return json.Marshal(minecraftClientJobResult{Status: "needs-reconciliation", InstanceID: input.InstanceID, ErrorCode: "outcome_uncertain"})
	default:
		return nil, errors.New("unsupported Minecraft client job type")
	}
}

func validateMinecraftClientJobInput(raw json.RawMessage) (minecraftClientJobInput, json.RawMessage, error) {
	var input minecraftClientJobInput
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobInputBytes || decodeStrictJSON(raw, &input) != nil ||
		!profileIDValid(input.InstanceID) || !minecraftAccountIDPattern.MatchString(input.AccountID) ||
		(input.SessionMode != "online" && input.SessionMode != "offline") || input.ExpectedUpdatedAt.IsZero() ||
		input.ExpectedUpdatedAt.Location() != time.UTC || input.Instance.CreatedAt.Location() != time.UTC || input.Instance.UpdatedAt.Location() != time.UTC ||
		input.Instance.Migration != nil && input.Instance.Migration.ImportedAt.Location() != time.UTC || input.Instance.ID != input.InstanceID ||
		!input.ExpectedUpdatedAt.Equal(input.Instance.UpdatedAt) || input.Instance.Validate() != nil {
		return minecraftClientJobInput{}, nil, errors.New("Minecraft client launch input is invalid")
	}
	canonical, err := json.Marshal(input)
	if err != nil || len(canonical) > MaxMinecraftClientJobInputBytes {
		return minecraftClientJobInput{}, nil, errors.New("Minecraft client launch input is invalid")
	}
	return input, canonical, nil
}

func validateMinecraftClientJobInputForType(jobType string, raw json.RawMessage) (json.RawMessage, error) {
	switch jobType {
	case MinecraftClientLaunchExisting:
		_, canonical, err := validateMinecraftClientJobInput(raw)
		return canonical, err
	case MinecraftClientInstallProfile:
		_, canonical, err := validateMinecraftClientInstallInput(raw)
		return canonical, err
	case MinecraftClientProvisionJava:
		_, canonical, err := validateMinecraftClientJavaProvisionInput(raw)
		return canonical, err
	case MinecraftClientStatusSession, MinecraftClientStopSession:
		_, canonical, err := validateMinecraftClientSessionInput(jobType, raw)
		return canonical, err
	case MinecraftClientImportModrinthPack:
		_, canonical, err := validateMinecraftClientPackImportInput(raw)
		return canonical, err
	case MinecraftClientBackupProfile:
		_, canonical, err := validateMinecraftClientBackupInput(raw)
		return canonical, err
	case MinecraftClientRestoreProfile:
		_, canonical, err := validateMinecraftClientRestoreInput(raw)
		return canonical, err
	default:
		return nil, errors.New("unsupported Minecraft client job type")
	}
}

func validateMinecraftClientJavaProvisionInput(raw json.RawMessage) (minecraftClientInstallInput, json.RawMessage, error) {
	input, canonical, err := validateMinecraftClientInstallInput(raw)
	if err != nil || input.Instance.Java.Source != profile.RuntimeManaged || input.Instance.Java.HomePath != fmt.Sprintf("runtime/java-%d", input.Instance.Java.MajorVersion) ||
		input.Instance.Paths.Runtime != input.Instance.Java.HomePath {
		return minecraftClientInstallInput{}, nil, errors.New("Minecraft Java provisioning input is invalid")
	}
	return input, canonical, nil
}

func validateMinecraftClientInstallInput(raw json.RawMessage) (minecraftClientInstallInput, json.RawMessage, error) {
	var input minecraftClientInstallInput
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobInputBytes || decodeStrictJSON(raw, &input) != nil ||
		!profileIDValid(input.InstanceID) || input.ExpectedUpdatedAt.IsZero() || input.ExpectedUpdatedAt.Location() != time.UTC ||
		input.Instance.CreatedAt.Location() != time.UTC || input.Instance.UpdatedAt.Location() != time.UTC ||
		input.Instance.Migration != nil && input.Instance.Migration.ImportedAt.Location() != time.UTC ||
		input.Instance.ID != input.InstanceID || !input.ExpectedUpdatedAt.Equal(input.Instance.UpdatedAt) || input.Instance.Validate() != nil {
		return minecraftClientInstallInput{}, nil, errors.New("Minecraft client profile install input is invalid")
	}
	canonical, err := json.Marshal(input)
	if err != nil || len(canonical) > MaxMinecraftClientJobInputBytes {
		return minecraftClientInstallInput{}, nil, errors.New("Minecraft client profile install input is invalid")
	}
	return input, canonical, nil
}

func validateMinecraftClientBackupInput(raw json.RawMessage) (minecraftClientBackupInput, json.RawMessage, error) {
	var input minecraftClientBackupInput
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobInputBytes || decodeStrictJSON(raw, &input) != nil ||
		!validMinecraftClientProfileSnapshot(input.InstanceID, input.ExpectedUpdatedAt, input.Instance) {
		return minecraftClientBackupInput{}, nil, errors.New("Minecraft client backup input is invalid")
	}
	canonical, err := json.Marshal(input)
	if err != nil || len(canonical) > MaxMinecraftClientJobInputBytes {
		return minecraftClientBackupInput{}, nil, errors.New("Minecraft client backup input is invalid")
	}
	return input, canonical, nil
}

func validateMinecraftClientRestoreRequestInput(raw json.RawMessage) (minecraftClientRestoreRequestInput, json.RawMessage, error) {
	var input minecraftClientRestoreRequestInput
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobInputBytes || decodeStrictJSON(raw, &input) != nil ||
		!validWorkerJobID(input.SourceBackupJobID) || !validMinecraftClientProfileSnapshot(input.InstanceID, input.ExpectedUpdatedAt, input.Instance) {
		return minecraftClientRestoreRequestInput{}, nil, errors.New("Minecraft client restore request input is invalid")
	}
	canonical, err := json.Marshal(input)
	if err != nil || len(canonical) > MaxMinecraftClientJobInputBytes {
		return minecraftClientRestoreRequestInput{}, nil, errors.New("Minecraft client restore request input is invalid")
	}
	return input, canonical, nil
}

func validateMinecraftClientRestoreInput(raw json.RawMessage) (minecraftClientRestoreInput, json.RawMessage, error) {
	var input minecraftClientRestoreInput
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobInputBytes || decodeStrictJSON(raw, &input) != nil ||
		!validWorkerJobID(input.SourceBackupJobID) || !minecraftClientBackupIDPattern.MatchString(input.BackupID) ||
		!validMinecraftClientProfileSnapshot(input.InstanceID, input.ExpectedUpdatedAt, input.Instance) {
		return minecraftClientRestoreInput{}, nil, errors.New("Minecraft client restore input is invalid")
	}
	canonical, err := json.Marshal(input)
	if err != nil || len(canonical) > MaxMinecraftClientJobInputBytes {
		return minecraftClientRestoreInput{}, nil, errors.New("Minecraft client restore input is invalid")
	}
	return input, canonical, nil
}

func validMinecraftClientProfileSnapshot(instanceID string, expectedUpdatedAt time.Time, instance profile.Instance) bool {
	return profileIDValid(instanceID) && !expectedUpdatedAt.IsZero() && expectedUpdatedAt.Location() == time.UTC &&
		instance.CreatedAt.Location() == time.UTC && instance.UpdatedAt.Location() == time.UTC &&
		(instance.Migration == nil || instance.Migration.ImportedAt.Location() == time.UTC) && instance.ID == instanceID &&
		expectedUpdatedAt.Equal(instance.UpdatedAt) && instance.Validate() == nil
}

func profileSnapshotsEqual(left, right profile.Instance) bool {
	a, errA := json.Marshal(left)
	b, errB := json.Marshal(right)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

func validateMinecraftClientSessionInput(jobType string, raw json.RawMessage) (minecraftClientSessionInput, json.RawMessage, error) {
	var input minecraftClientSessionInput
	if (jobType != MinecraftClientStatusSession && jobType != MinecraftClientStopSession) || len(raw) == 0 ||
		len(raw) > MaxMinecraftClientJobInputBytes || decodeStrictJSON(raw, &input) != nil ||
		!validWorkerJobID(input.TargetLaunchJobID) || !profileIDValid(input.InstanceID) || input.ExpectedUpdatedAt.IsZero() ||
		input.ExpectedUpdatedAt.Location() != time.UTC || input.Instance.CreatedAt.Location() != time.UTC || input.Instance.UpdatedAt.Location() != time.UTC ||
		input.Instance.Migration != nil && input.Instance.Migration.ImportedAt.Location() != time.UTC ||
		input.Instance.ID != input.InstanceID || !input.ExpectedUpdatedAt.Equal(input.Instance.UpdatedAt) || input.Instance.Validate() != nil {
		return minecraftClientSessionInput{}, nil, errors.New("Minecraft client session input is invalid")
	}
	canonical, err := json.Marshal(input)
	if err != nil || len(canonical) > MaxMinecraftClientJobInputBytes {
		return minecraftClientSessionInput{}, nil, errors.New("Minecraft client session input is invalid")
	}
	return input, canonical, nil
}

func validateMinecraftClientJobResult(raw json.RawMessage, input minecraftClientJobInput) (minecraftClientJobResult, json.RawMessage, error) {
	var result minecraftClientJobResult
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobResultBytes || decodeStrictJSON(raw, &result) != nil ||
		result.InstanceID != input.InstanceID || result.SessionMode != input.SessionMode {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client launch result is invalid")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client launch result is invalid")
	}
	switch result.Status {
	case "started":
		startedAt, err := time.Parse(time.RFC3339Nano, result.StartedAt)
		if err != nil || result.ErrorCode != "" || !startedAt.Equal(startedAt.UTC()) || !hasExactJSONKeys(fields, "status", "instanceId", "sessionMode", "startedAt") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client started result is invalid")
		}
	case "failed", "needs-reconciliation":
		if result.StartedAt != "" || !minecraftClientJobErrorCodes[result.ErrorCode] ||
			result.Status == "needs-reconciliation" && result.ErrorCode != "outcome_uncertain" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "sessionMode", "errorCode") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client terminal error result is invalid")
		}
	default:
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client result status is invalid")
	}
	canonical, err := json.Marshal(result)
	if err != nil || len(canonical) > MaxMinecraftClientJobResultBytes {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client result is invalid")
	}
	return result, canonical, nil
}

func validateMinecraftClientJobResultForType(jobType string, rawInput, rawResult json.RawMessage) (minecraftClientJobResult, json.RawMessage, error) {
	switch jobType {
	case MinecraftClientLaunchExisting:
		input, _, err := validateMinecraftClientJobInput(rawInput)
		if err != nil {
			return minecraftClientJobResult{}, nil, err
		}
		return validateMinecraftClientJobResult(rawResult, input)
	case MinecraftClientInstallProfile:
		input, _, err := validateMinecraftClientInstallInput(rawInput)
		if err != nil {
			return minecraftClientJobResult{}, nil, err
		}
		return validateMinecraftClientInstallResult(rawResult, input)
	case MinecraftClientProvisionJava:
		input, _, err := validateMinecraftClientJavaProvisionInput(rawInput)
		if err != nil {
			return minecraftClientJobResult{}, nil, err
		}
		return validateMinecraftClientJavaProvisionResult(rawResult, input)
	case MinecraftClientStatusSession, MinecraftClientStopSession:
		input, _, err := validateMinecraftClientSessionInput(jobType, rawInput)
		if err != nil {
			return minecraftClientJobResult{}, nil, err
		}
		return validateMinecraftClientSessionResult(jobType, rawResult, input)
	case MinecraftClientImportModrinthPack:
		input, _, err := validateMinecraftClientPackImportInput(rawInput)
		if err != nil {
			return minecraftClientJobResult{}, nil, err
		}
		result, canonical, err := validateMinecraftClientPackImportResult(rawResult, input)
		return minecraftClientJobResult{Status: result.Status, InstanceID: result.InstanceID, ErrorCode: result.ErrorCode}, canonical, err
	case MinecraftClientBackupProfile:
		input, _, err := validateMinecraftClientBackupInput(rawInput)
		if err != nil {
			return minecraftClientJobResult{}, nil, err
		}
		return validateMinecraftClientBackupResult(rawResult, input)
	case MinecraftClientRestoreProfile:
		input, _, err := validateMinecraftClientRestoreInput(rawInput)
		if err != nil {
			return minecraftClientJobResult{}, nil, err
		}
		return validateMinecraftClientRestoreResult(rawResult, input)
	default:
		return minecraftClientJobResult{}, nil, errors.New("unsupported Minecraft client job type")
	}
}

func validateMinecraftClientBackupResult(raw json.RawMessage, input minecraftClientBackupInput) (minecraftClientJobResult, json.RawMessage, error) {
	var result minecraftClientJobResult
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobResultBytes || decodeStrictJSON(raw, &result) != nil || result.InstanceID != input.InstanceID {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client backup result is invalid")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client backup result is invalid")
	}
	switch result.Status {
	case "backed-up":
		completedAt, err := time.Parse(time.RFC3339Nano, result.CompletedAt)
		if err != nil || !completedAt.Equal(completedAt.UTC()) || !minecraftClientBackupIDPattern.MatchString(result.BackupID) ||
			result.FileCount < 1 || result.FileCount > MaxMinecraftClientProgressFiles || result.TotalBytes < 0 || result.TotalBytes > MaxMinecraftClientProgressBytes || result.ErrorCode != "" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "backupId", "fileCount", "totalBytes", "completedAt") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client backup success result is invalid")
		}
	case "failed", "needs-reconciliation":
		if result.BackupID != "" || result.FileCount != 0 || result.TotalBytes != 0 || result.CompletedAt != "" ||
			!minecraftClientBackupErrorCodes[result.ErrorCode] || result.Status == "needs-reconciliation" && result.ErrorCode != "outcome_uncertain" || result.Status == "failed" && result.ErrorCode == "outcome_uncertain" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "errorCode") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client backup failure result is invalid")
		}
	default:
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client backup result status is invalid")
	}
	var canonical []byte
	var err error
	if result.Status == "backed-up" {
		canonical, err = json.Marshal(struct {
			Status      string `json:"status"`
			InstanceID  string `json:"instanceId"`
			BackupID    string `json:"backupId"`
			FileCount   int64  `json:"fileCount"`
			TotalBytes  int64  `json:"totalBytes"`
			CompletedAt string `json:"completedAt"`
		}{result.Status, result.InstanceID, result.BackupID, result.FileCount, result.TotalBytes, result.CompletedAt})
	} else {
		canonical, err = json.Marshal(result)
	}
	if err != nil || len(canonical) > MaxMinecraftClientJobResultBytes {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client backup result is invalid")
	}
	return result, canonical, nil
}

func validateMinecraftClientRestoreResult(raw json.RawMessage, input minecraftClientRestoreInput) (minecraftClientJobResult, json.RawMessage, error) {
	var result minecraftClientJobResult
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobResultBytes || decodeStrictJSON(raw, &result) != nil || result.InstanceID != input.InstanceID {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client restore result is invalid")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client restore result is invalid")
	}
	switch result.Status {
	case "restored":
		completedAt, err := time.Parse(time.RFC3339Nano, result.CompletedAt)
		if err != nil || !completedAt.Equal(completedAt.UTC()) || result.BackupID != input.BackupID || result.ErrorCode != "" ||
			result.FileCount != 0 || result.TotalBytes != 0 || !hasExactJSONKeys(fields, "status", "instanceId", "backupId", "completedAt") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client restore success result is invalid")
		}
	case "failed", "needs-reconciliation":
		if result.BackupID != "" || result.FileCount != 0 || result.TotalBytes != 0 || result.CompletedAt != "" ||
			!minecraftClientRestoreErrorCodes[result.ErrorCode] || result.Status == "needs-reconciliation" && result.ErrorCode != "outcome_uncertain" || result.Status == "failed" && result.ErrorCode == "outcome_uncertain" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "errorCode") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client restore failure result is invalid")
		}
	default:
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client restore result status is invalid")
	}
	canonical, err := json.Marshal(result)
	if err != nil || len(canonical) > MaxMinecraftClientJobResultBytes {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client restore result is invalid")
	}
	return result, canonical, nil
}

func validateMinecraftClientJobProgress(raw json.RawMessage) (MinecraftClientJobProgress, json.RawMessage, error) {
	var progress MinecraftClientJobProgress
	if len(raw) == 0 || len(raw) > 512 || decodeStrictJSON(raw, &progress) != nil {
		return MinecraftClientJobProgress{}, nil, errors.New("Minecraft client job progress is invalid")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) < 1 || len(fields) > 5 {
		return MinecraftClientJobProgress{}, nil, errors.New("Minecraft client job progress is invalid")
	}
	for key := range fields {
		switch key {
		case "phase", "completedFiles", "totalFiles", "completedBytes", "totalBytes":
		default:
			return MinecraftClientJobProgress{}, nil, errors.New("Minecraft client job progress has an unknown field")
		}
	}
	switch progress.Phase {
	case "preparing", "inspecting", "extracting", "downloading", "installing", "installing-game", "installing-loader", "publishing", "verifying":
	default:
		return MinecraftClientJobProgress{}, nil, errors.New("Minecraft client job progress phase is invalid")
	}
	if !validProgressPair(fields, progress.CompletedFiles, progress.TotalFiles, "completedFiles", "totalFiles", MaxMinecraftClientProgressFiles) ||
		!validProgressPair(fields, progress.CompletedBytes, progress.TotalBytes, "completedBytes", "totalBytes", MaxMinecraftClientProgressBytes) {
		return MinecraftClientJobProgress{}, nil, errors.New("Minecraft client job progress counters are invalid")
	}
	canonical, err := json.Marshal(progress)
	if err != nil || len(canonical) > 512 {
		return MinecraftClientJobProgress{}, nil, errors.New("Minecraft client job progress is invalid")
	}
	return progress, canonical, nil
}

func validProgressPair(fields map[string]json.RawMessage, completed, total *int64, completedKey, totalKey string, maximum int64) bool {
	_, hasCompleted := fields[completedKey]
	_, hasTotal := fields[totalKey]
	if hasCompleted != hasTotal || hasCompleted != (completed != nil && total != nil) {
		return false
	}
	if !hasCompleted {
		return true
	}
	return *completed >= 0 && *total >= 0 && *completed <= *total && *total <= maximum
}

func validateMinecraftClientSessionResult(jobType string, raw json.RawMessage, input minecraftClientSessionInput) (minecraftClientJobResult, json.RawMessage, error) {
	var result minecraftClientJobResult
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobResultBytes || decodeStrictJSON(raw, &result) != nil ||
		result.TargetLaunchJobID != input.TargetLaunchJobID || result.InstanceID != input.InstanceID {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client session result is invalid")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client session result is invalid")
	}
	if result.Status == "failed" || result.Status == "needs-reconciliation" {
		if result.ObservedAt != "" || result.CompletedAt != "" || result.SessionMode != "" || result.StartedAt != "" ||
			result.GameVersion != "" || result.Loader != "" || !minecraftClientSessionErrorCodes[result.ErrorCode] ||
			result.Status == "needs-reconciliation" && result.ErrorCode != "outcome_uncertain" ||
			!hasExactJSONKeys(fields, "targetLaunchJobId", "instanceId", "status", "errorCode") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client session failure result is invalid")
		}
	} else if jobType == MinecraftClientStatusSession {
		observedAt, err := time.Parse(time.RFC3339Nano, result.ObservedAt)
		if err != nil || !observedAt.Equal(observedAt.UTC()) || result.Status != "running" && result.Status != "stopped" && result.Status != "unknown" ||
			result.CompletedAt != "" || result.ErrorCode != "" || !hasExactJSONKeys(fields, "targetLaunchJobId", "instanceId", "status", "observedAt") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client status result is invalid")
		}
	} else {
		completedAt, err := time.Parse(time.RFC3339Nano, result.CompletedAt)
		if err != nil || !completedAt.Equal(completedAt.UTC()) || result.Status != "stopped" && result.Status != "not-running" && result.Status != "unknown" ||
			result.ObservedAt != "" || result.ErrorCode != "" || !hasExactJSONKeys(fields, "targetLaunchJobId", "instanceId", "status", "completedAt") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client stop result is invalid")
		}
	}
	canonical, err := json.Marshal(result)
	if err != nil || len(canonical) > MaxMinecraftClientJobResultBytes {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client session result is invalid")
	}
	return result, canonical, nil
}

func validateMinecraftClientInstallResult(raw json.RawMessage, input minecraftClientInstallInput) (minecraftClientJobResult, json.RawMessage, error) {
	var result minecraftClientJobResult
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobResultBytes || decodeStrictJSON(raw, &result) != nil || result.InstanceID != input.InstanceID {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client install result is invalid")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client install result is invalid")
	}
	switch result.Status {
	case "cancelled":
		if result.SessionMode != "" || result.StartedAt != "" || result.GameVersion != "" || result.Loader != "" || result.CompletedAt != "" || result.ErrorCode != "" ||
			!hasExactJSONKeys(fields, "status", "instanceId") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client install cancellation result is invalid")
		}
	case "installed":
		completedAt, err := time.Parse(time.RFC3339Nano, result.CompletedAt)
		if err != nil || !completedAt.Equal(completedAt.UTC()) || result.GameVersion != input.Instance.GameVersion ||
			result.Loader != minecraftClientLoaderResult(input.Instance.Loader) || result.ErrorCode != "" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "gameVersion", "loader", "completedAt") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client installed result is invalid")
		}
	case "failed", "needs-reconciliation":
		if result.SessionMode != "" || result.StartedAt != "" || result.GameVersion != "" || result.Loader != "" || result.CompletedAt != "" ||
			!minecraftClientInstallErrorCodes[result.ErrorCode] || result.Status == "needs-reconciliation" && result.ErrorCode != "outcome_uncertain" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "errorCode") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft client install failure result is invalid")
		}
	default:
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client install result status is invalid")
	}
	canonical, err := json.Marshal(result)
	if err != nil || len(canonical) > MaxMinecraftClientJobResultBytes {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft client install result is invalid")
	}
	return result, canonical, nil
}

func validateMinecraftClientJavaProvisionResult(raw json.RawMessage, input minecraftClientInstallInput) (minecraftClientJobResult, json.RawMessage, error) {
	var result minecraftClientJobResult
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobResultBytes || decodeStrictJSON(raw, &result) != nil || result.InstanceID != input.InstanceID {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft Java provisioning result is invalid")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft Java provisioning result is invalid")
	}
	switch result.Status {
	case "cancelled":
		if result.JavaMajorVersion != 0 || result.CompletedAt != "" || result.ErrorCode != "" ||
			!hasExactJSONKeys(fields, "status", "instanceId") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft Java cancellation result is invalid")
		}
	case "provisioned":
		completedAt, err := time.Parse(time.RFC3339Nano, result.CompletedAt)
		if err != nil || !completedAt.Equal(completedAt.UTC()) || result.JavaMajorVersion != input.Instance.Java.MajorVersion || result.ErrorCode != "" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "javaMajorVersion", "completedAt") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft Java provisioning success result is invalid")
		}
	case "failed", "needs-reconciliation":
		if result.JavaMajorVersion != 0 || result.CompletedAt != "" || !minecraftClientJavaProvisionErrorCodes[result.ErrorCode] ||
			result.Status == "needs-reconciliation" && result.ErrorCode != "outcome_uncertain" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "errorCode") {
			return minecraftClientJobResult{}, nil, errors.New("Minecraft Java provisioning failure result is invalid")
		}
	default:
		return minecraftClientJobResult{}, nil, errors.New("Minecraft Java provisioning result status is invalid")
	}
	canonical, err := json.Marshal(result)
	if err != nil || len(canonical) > MaxMinecraftClientJobResultBytes {
		return minecraftClientJobResult{}, nil, errors.New("Minecraft Java provisioning result is invalid")
	}
	return result, canonical, nil
}

func minecraftClientLoaderResult(loader profile.Loader) string {
	if loader.Kind == profile.LoaderVanilla {
		return string(loader.Kind)
	}
	return string(loader.Kind) + "@" + loader.Version
}

func decodeStrictJSON(raw []byte, target any) error {
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := consumeJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is invalid")
			}
			if _, exists := seen[key]; exists {
				return errors.New("duplicate JSON object key")
			}
			seen[key] = struct{}{}
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return errors.New("JSON delimiter is invalid")
	}
}

func hasExactJSONKeys(fields map[string]json.RawMessage, keys ...string) bool {
	if len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, exists := fields[key]; !exists {
			return false
		}
	}
	return true
}

func profileIDValid(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func workerSupportsMinecraftClient(worker Worker) bool {
	if worker.Platform != "linux" {
		return false
	}
	for _, capability := range worker.Capabilities {
		if capability == "minecraft.client" {
			return true
		}
	}
	return false
}

func scanMinecraftClientJob(row *sql.Row) (MinecraftClientJob, error) {
	var job MinecraftClientJob
	var inputJSON, leaseExpires, leaseStarted, resultJSON, createdAt, updatedAt, progressJSON, progressUpdatedAt string
	if err := row.Scan(&job.ID, &job.OwnerSubject, &job.WorkerID, &job.RequestKey, &job.Type, &inputJSON, &job.State, &job.Attempt,
		&job.LeaseTokenHash, &leaseExpires, &leaseStarted, &resultJSON, &job.ErrorCode, &createdAt, &updatedAt, &progressJSON, &progressUpdatedAt, &job.CancelRequested); err != nil {
		return MinecraftClientJob{}, err
	}
	job.Input = json.RawMessage(inputJSON)
	if canonical, err := validateMinecraftClientJobInputForType(job.Type, job.Input); err != nil || !bytes.Equal(canonical, job.Input) {
		return MinecraftClientJob{}, errors.New("stored Minecraft client job input is invalid")
	}
	var err error
	if job.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return MinecraftClientJob{}, errors.New("stored Minecraft client job timestamp is invalid")
	}
	if job.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
		return MinecraftClientJob{}, errors.New("stored Minecraft client job timestamp is invalid")
	}
	if leaseExpires != "" {
		parsed, parseErr := parseTimestamp(leaseExpires)
		if parseErr != nil {
			return MinecraftClientJob{}, errors.New("stored Minecraft client lease is invalid")
		}
		job.LeaseExpiresAt = &parsed
	}
	if leaseStarted != "" {
		parsed, parseErr := parseTimestamp(leaseStarted)
		if parseErr != nil {
			return MinecraftClientJob{}, errors.New("stored Minecraft client lease start is invalid")
		}
		job.LeaseStartedAt = &parsed
	}
	if resultJSON != "" {
		result, canonical, err := validateMinecraftClientJobResultForType(job.Type, job.Input, json.RawMessage(resultJSON))
		if err != nil || !bytes.Equal(canonical, []byte(resultJSON)) {
			return MinecraftClientJob{}, errors.New("stored Minecraft client result is invalid")
		}
		job.Result = canonical
		if !minecraftClientJobResultMatchesState(job.Type, job.State, result.Status) ||
			job.Type != MinecraftClientStatusSession && job.Type != MinecraftClientStopSession && job.ErrorCode != result.ErrorCode ||
			(job.Type == MinecraftClientStatusSession || job.Type == MinecraftClientStopSession) &&
				(job.State == "needs-reconciliation" && job.ErrorCode != "outcome_uncertain" ||
					job.State == "failed" && job.ErrorCode != result.ErrorCode || job.State == "succeeded" && job.ErrorCode != "") {
			return MinecraftClientJob{}, errors.New("stored Minecraft client result does not match its state")
		}
	}
	if progressJSON != "" {
		progress, canonical, err := validateMinecraftClientJobProgress(json.RawMessage(progressJSON))
		if err != nil || !bytes.Equal(canonical, []byte(progressJSON)) ||
			(job.Type != MinecraftClientInstallProfile && job.Type != MinecraftClientProvisionJava && job.Type != MinecraftClientImportModrinthPack) || progressUpdatedAt == "" {
			return MinecraftClientJob{}, errors.New("stored Minecraft client progress is invalid")
		}
		updatedAt, err := parseTimestamp(progressUpdatedAt)
		if err != nil || updatedAt.Before(job.CreatedAt) {
			return MinecraftClientJob{}, errors.New("stored Minecraft client progress timestamp is invalid")
		}
		job.Progress, job.ProgressUpdatedAt = &progress, &updatedAt
	} else if progressUpdatedAt != "" {
		return MinecraftClientJob{}, errors.New("stored Minecraft client progress timestamp has no progress")
	}
	if !validWorkerJobID(job.ID) || !validWorkerOwner(job.OwnerSubject) || !validRecoveryDeviceID(job.WorkerID) ||
		!validWorkerText(job.RequestKey, 128) || strings.TrimSpace(job.RequestKey) != job.RequestKey || job.Attempt < 0 || job.Attempt > MaxWorkerJobAttempts ||
		!validMinecraftClientJobState(job.State) {
		return MinecraftClientJob{}, errors.New("stored Minecraft client job fields are invalid")
	}
	if job.State == "leased" {
		if job.Attempt < 1 || !validWorkerCodeHash(job.LeaseTokenHash) || job.LeaseExpiresAt == nil || job.LeaseStartedAt == nil || job.Result != nil || job.ErrorCode != "" {
			return MinecraftClientJob{}, errors.New("stored Minecraft client lease is inconsistent")
		}
	} else if job.LeaseTokenHash != "" || job.LeaseExpiresAt != nil || job.LeaseStartedAt != nil {
		return MinecraftClientJob{}, errors.New("stored inactive Minecraft client lease is inconsistent")
	}
	if job.State == "queued" || job.State == "cancelled" {
		if job.Result != nil || job.ErrorCode != "" {
			return MinecraftClientJob{}, errors.New("stored unfinished Minecraft client job has a result")
		}
	} else if job.State == "failed" || job.State == "needs-reconciliation" {
		if job.Result == nil || !minecraftClientJobErrorCodeAllowed(job.Type, job.ErrorCode) {
			return MinecraftClientJob{}, errors.New("stored Minecraft client failure has no bounded result")
		}
	} else if job.State == "succeeded" && job.Result == nil {
		return MinecraftClientJob{}, errors.New("stored successful Minecraft client job has no result")
	}
	return job, nil
}

func minecraftClientJobErrorCodeAllowed(jobType, code string) bool {
	switch jobType {
	case MinecraftClientLaunchExisting:
		return minecraftClientJobErrorCodes[code]
	case MinecraftClientInstallProfile:
		return minecraftClientInstallErrorCodes[code]
	case MinecraftClientProvisionJava:
		return minecraftClientJavaProvisionErrorCodes[code]
	case MinecraftClientStatusSession, MinecraftClientStopSession:
		return minecraftClientSessionErrorCodes[code]
	case MinecraftClientImportModrinthPack:
		return minecraftPackImportErrorCodes[code]
	case MinecraftClientBackupProfile:
		return minecraftClientBackupErrorCodes[code]
	case MinecraftClientRestoreProfile:
		return minecraftClientRestoreErrorCodes[code]
	default:
		return false
	}
}

func minecraftClientJobResultMatchesState(jobType, state, resultStatus string) bool {
	switch state {
	case "succeeded":
		switch jobType {
		case MinecraftClientLaunchExisting:
			return resultStatus == "started"
		case MinecraftClientInstallProfile:
			return resultStatus == "installed"
		case MinecraftClientProvisionJava:
			return resultStatus == "provisioned"
		case MinecraftClientStatusSession:
			return resultStatus == "running" || resultStatus == "stopped" || resultStatus == "unknown"
		case MinecraftClientStopSession:
			return resultStatus == "stopped" || resultStatus == "not-running" || resultStatus == "unknown"
		case MinecraftClientImportModrinthPack:
			return resultStatus == "imported"
		case MinecraftClientBackupProfile:
			return resultStatus == "backed-up"
		case MinecraftClientRestoreProfile:
			return resultStatus == "restored"
		}
	case "failed":
		return (jobType == MinecraftClientLaunchExisting || jobType == MinecraftClientInstallProfile || jobType == MinecraftClientProvisionJava || jobType == MinecraftClientImportModrinthPack || jobType == MinecraftClientBackupProfile || jobType == MinecraftClientRestoreProfile ||
			jobType == MinecraftClientStatusSession || jobType == MinecraftClientStopSession) && resultStatus == "failed"
	case "needs-reconciliation":
		if jobType == MinecraftClientStatusSession || jobType == MinecraftClientStopSession {
			return resultStatus == "needs-reconciliation"
		}
		return resultStatus == "needs-reconciliation"
	}
	return false
}

func validMinecraftClientJobState(state string) bool {
	switch state {
	case "queued", "leased", "succeeded", "failed", "needs-reconciliation", "cancelled":
		return true
	default:
		return false
	}
}
