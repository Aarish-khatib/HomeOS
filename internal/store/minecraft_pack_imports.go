package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"homeos/internal/minecraft/profile"
)

const (
	MinecraftClientImportModrinthPack   = "minecraft.client.import-modrinth-pack"
	MinecraftPackImportWorkerCapability = "minecraft.client.pack-import.v1"
	MaxMinecraftPackArchiveBytes        = int64(1 << 30)
	MaxMinecraftPackOptionalPaths       = 10_000
	MaxMinecraftPackImportedFiles       = 20_000
	MaxMinecraftPackPathBytes           = 1024
	MaxMinecraftPackSelectionBytes      = 16 << 20
	MaxMinecraftPackReportBytes         = 16 << 20
	MinecraftPackResourceMaxLifetime    = 30 * 24 * time.Hour
	MaxMinecraftPackUploadsPerOwner     = 4
	MaxMinecraftPackUploadBytesPerOwner = int64(4 << 30)
	MaxMinecraftPackImportedBytes       = int64(2 << 30)
)

type MinecraftPackUpload struct {
	ID            string    `json:"uploadId"`
	OwnerSubject  string    `json:"ownerSubject,omitempty"`
	WorkerID      string    `json:"workerId"`
	RequestKey    string    `json:"-"`
	ArchiveSHA256 string    `json:"archiveSha256"`
	ArchiveSize   int64     `json:"archiveSize"`
	CreatedAt     time.Time `json:"createdAt"`
	ExpiresAt     time.Time `json:"expiresAt"`
}

// MinecraftPackSelection stores the exact explicit optional-file selection.
// The JSON payload and its digest are persisted separately from the job input,
// because the maximum pack file count can exceed what a job snapshot can hold.
type MinecraftPackSelection struct {
	ID                    string    `json:"selectionId"`
	OwnerSubject          string    `json:"ownerSubject,omitempty"`
	WorkerID              string    `json:"workerId"`
	UploadID              string    `json:"uploadId"`
	ArchiveSHA256         string    `json:"archiveSha256"`
	ReportID              string    `json:"reportId"`
	ReportSHA256          string    `json:"reportSha256"`
	SelectionSHA256       string    `json:"selectionSha256"`
	SelectedOptionalPaths []string  `json:"selectedOptionalPaths"`
	RequestKey            string    `json:"-"`
	CreatedAt             time.Time `json:"createdAt"`
	ExpiresAt             time.Time `json:"expiresAt"`
}

type MinecraftPackReport struct {
	ID            string          `json:"reportId"`
	OwnerSubject  string          `json:"ownerSubject,omitempty"`
	WorkerID      string          `json:"workerId"`
	UploadID      string          `json:"uploadId"`
	ArchiveSHA256 string          `json:"archiveSha256"`
	ReportSHA256  string          `json:"reportSha256"`
	ReportJSON    json.RawMessage `json:"report"`
	RequestKey    string          `json:"-"`
	CreatedAt     time.Time       `json:"createdAt"`
	ExpiresAt     time.Time       `json:"expiresAt"`
}

type MinecraftPackCleanup struct {
	UploadIDs         []string `json:"uploadIds"`
	RetainedUploadIDs []string `json:"retainedUploadIds"`
	ReportIDs         []string `json:"reportIds"`
	SelectionIDs      []string `json:"selectionIds"`
}

type minecraftPackOptionalSelection struct {
	SelectedOptionalPaths []string `json:"selectedOptionalPaths"`
}

type minecraftClientPackImportInput struct {
	InstanceID        string           `json:"instanceId"`
	ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
	Instance          profile.Instance `json:"instance"`
	UploadID          string           `json:"uploadId"`
	ArchiveSHA256     string           `json:"archiveSha256"`
	ReportID          string           `json:"reportId"`
	ReportSHA256      string           `json:"reportSha256"`
	SelectionID       string           `json:"selectionId"`
	SelectionSHA256   string           `json:"selectionSha256"`
}

type minecraftClientPackImportResult struct {
	Status          string `json:"status"`
	InstanceID      string `json:"instanceId"`
	ArchiveSHA256   string `json:"archiveSha256"`
	ReportID        string `json:"reportId"`
	SelectionSHA256 string `json:"selectionSha256"`
	Files           int    `json:"files,omitempty"`
	Bytes           int64  `json:"bytes,omitempty"`
	CompletedAt     string `json:"completedAt,omitempty"`
	ErrorCode       string `json:"errorCode,omitempty"`
}

var minecraftPackImportErrorCodes = map[string]bool{
	"archive_changed": true, "download_failed": true, "import_failed": true,
	"install_conflict": true, "job_id_conflict": true, "outcome_uncertain": true,
	"pack_invalid": true, "profile_metadata_changed": true, "unsupported_platform": true,
}

// CreateMinecraftPackUpload records a fully published private archive blob.
// The caller must have streamed, hashed, fsynced, and atomically published the
// content before calling this method. The row and audit event commit together.
func (s *Store) CreateMinecraftPackUpload(ctx context.Context, upload MinecraftPackUpload, event AuditEvent) (MinecraftPackUpload, bool, error) {
	now := time.Now().UTC()
	if upload.CreatedAt.IsZero() {
		upload.CreatedAt = now
	}
	if !validMinecraftPackUpload(upload) || !validWorkerJobAudit(event, upload.OwnerSubject, upload.ID, "minecraft.pack.upload.create") {
		return MinecraftPackUpload{}, false, errors.New("Minecraft pack upload fields are invalid")
	}
	if !validPackExpiry(upload.CreatedAt, upload.ExpiresAt, now) {
		return MinecraftPackUpload{}, false, ErrWorkerJobConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftPackUpload{}, false, errors.New("Minecraft pack upload transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, upload.WorkerID))
	if err != nil || worker.OwnerSubject != upload.OwnerSubject || worker.State != "active" {
		return MinecraftPackUpload{}, false, ErrWorkerJobUnavailable
	}
	if !workerSupportsMinecraftPackImport(worker) {
		return MinecraftPackUpload{}, false, ErrWorkerJobIncompatible
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, upload.OwnerSubject, now); err != nil || !active {
		return MinecraftPackUpload{}, false, ErrWorkerJobUnavailable
	}
	var previous MinecraftPackUpload
	previous, err = scanMinecraftPackUpload(tx.QueryRowContext(ctx, `SELECT upload_id,owner_subject,worker_id,request_key,archive_sha256,archive_size,created_at,expires_at
		FROM minecraft_pack_uploads WHERE owner_subject=? AND request_key=?`, upload.OwnerSubject, upload.RequestKey))
	if err == nil {
		if previous.WorkerID != upload.WorkerID || previous.ArchiveSHA256 != upload.ArchiveSHA256 || previous.ArchiveSize != upload.ArchiveSize {
			return MinecraftPackUpload{}, false, ErrWorkerJobConflict
		}
		return previous, false, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return MinecraftPackUpload{}, false, errors.New("Minecraft pack upload idempotency key could not be checked")
	}
	var activeCount int
	var activeBytes int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(archive_size),0) FROM minecraft_pack_uploads
		WHERE owner_subject=? AND expires_at>?`, upload.OwnerSubject, timestamp(now)).Scan(&activeCount, &activeBytes); err != nil {
		return MinecraftPackUpload{}, false, errors.New("Minecraft pack upload quota could not be checked")
	}
	if activeCount >= MaxMinecraftPackUploadsPerOwner || activeBytes > MaxMinecraftPackUploadBytesPerOwner-upload.ArchiveSize {
		return MinecraftPackUpload{}, false, ErrWorkerJobCapacity
	}
	upload.CreatedAt = now
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_pack_uploads(upload_id,owner_subject,worker_id,request_key,archive_sha256,archive_size,created_at,expires_at)
		VALUES(?,?,?,?,?,?,?,?)`, upload.ID, upload.OwnerSubject, upload.WorkerID, upload.RequestKey, upload.ArchiveSHA256,
		upload.ArchiveSize, timestamp(upload.CreatedAt), timestamp(upload.ExpiresAt)); err != nil {
		return MinecraftPackUpload{}, false, errors.New("Minecraft pack upload metadata could not be stored")
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return MinecraftPackUpload{}, false, errors.New("Minecraft pack upload audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftPackUpload{}, false, errors.New("Minecraft pack upload transaction could not commit")
	}
	return upload, true, nil
}

// GetMinecraftPackUpload hides foreign-owner, wrong-worker, and expired uploads
// behind the same unavailable error.
func (s *Store) GetMinecraftPackUpload(ctx context.Context, ownerSubject, workerID, uploadID string, now time.Time) (MinecraftPackUpload, error) {
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(workerID) || !validWorkerJobID(uploadID) || now.IsZero() {
		return MinecraftPackUpload{}, ErrWorkerJobUnavailable
	}
	upload, err := scanMinecraftPackUpload(s.db.QueryRowContext(ctx, `SELECT upload_id,owner_subject,worker_id,request_key,archive_sha256,archive_size,created_at,expires_at
		FROM minecraft_pack_uploads WHERE upload_id=? AND owner_subject=? AND worker_id=? AND expires_at>?`, uploadID, ownerSubject, workerID, timestamp(now.UTC())))
	if err != nil {
		return MinecraftPackUpload{}, ErrWorkerJobUnavailable
	}
	return upload, nil
}

// CreateMinecraftPackReport stores the immutable parser report separately
// from job input/result JSON. The report digest is computed over the exact
// stored bytes and bound to the original uploaded archive digest.
func (s *Store) CreateMinecraftPackReport(ctx context.Context, report MinecraftPackReport, event AuditEvent) (MinecraftPackReport, bool, error) {
	if !validWorkerJobID(report.ID) || !validWorkerOwner(report.OwnerSubject) || !validRecoveryDeviceID(report.WorkerID) ||
		!validWorkerJobID(report.UploadID) || !validWorkerCodeHash(report.ArchiveSHA256) ||
		!validWorkerText(report.RequestKey, 128) || strings.TrimSpace(report.RequestKey) != report.RequestKey ||
		len(report.ReportJSON) < 2 || len(report.ReportJSON) > MaxMinecraftPackReportBytes || rejectDuplicateJSONKeys(report.ReportJSON) != nil ||
		!validWorkerJobAudit(event, report.OwnerSubject, report.ID, "minecraft.pack.report.create") {
		return MinecraftPackReport{}, false, errors.New("Minecraft pack report fields are invalid")
	}
	var object map[string]json.RawMessage
	if decodeStrictJSON(report.ReportJSON, &object) != nil || object == nil {
		return MinecraftPackReport{}, false, errors.New("Minecraft pack report must be a JSON object")
	}
	digest := sha256.Sum256(report.ReportJSON)
	report.ReportSHA256 = hex.EncodeToString(digest[:])
	now := time.Now().UTC()
	if report.CreatedAt.IsZero() {
		report.CreatedAt = now
	}
	if !validPackExpiry(report.CreatedAt, report.ExpiresAt, now) {
		return MinecraftPackReport{}, false, ErrWorkerJobConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftPackReport{}, false, errors.New("Minecraft pack report transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, report.WorkerID))
	if err != nil || worker.OwnerSubject != report.OwnerSubject || worker.State != "active" {
		return MinecraftPackReport{}, false, ErrWorkerJobUnavailable
	}
	if !workerSupportsMinecraftPackImport(worker) {
		return MinecraftPackReport{}, false, ErrWorkerJobIncompatible
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, report.OwnerSubject, now); err != nil || !active {
		return MinecraftPackReport{}, false, ErrWorkerJobUnavailable
	}
	upload, err := scanMinecraftPackUpload(tx.QueryRowContext(ctx, `SELECT upload_id,owner_subject,worker_id,request_key,archive_sha256,archive_size,created_at,expires_at
		FROM minecraft_pack_uploads WHERE upload_id=? AND owner_subject=? AND worker_id=? AND archive_sha256=? AND expires_at>?`,
		report.UploadID, report.OwnerSubject, report.WorkerID, report.ArchiveSHA256, timestamp(now)))
	if err != nil || report.ExpiresAt.After(upload.ExpiresAt) {
		return MinecraftPackReport{}, false, ErrWorkerJobUnavailable
	}
	var previous MinecraftPackReport
	previous, err = scanMinecraftPackReport(tx.QueryRowContext(ctx, `SELECT report_id,owner_subject,worker_id,upload_id,archive_sha256,report_sha256,report_json,request_key,created_at,expires_at
		FROM minecraft_pack_reports WHERE owner_subject=? AND request_key=?`, report.OwnerSubject, report.RequestKey))
	if err == nil {
		if previous.WorkerID != report.WorkerID || previous.UploadID != report.UploadID || previous.ArchiveSHA256 != report.ArchiveSHA256 ||
			previous.ReportSHA256 != report.ReportSHA256 {
			return MinecraftPackReport{}, false, ErrWorkerJobConflict
		}
		return previous, false, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return MinecraftPackReport{}, false, errors.New("Minecraft pack report idempotency key could not be checked")
	}
	report.CreatedAt = now
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_pack_reports(report_id,owner_subject,worker_id,upload_id,archive_sha256,report_sha256,report_json,request_key,created_at,expires_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, report.ID, report.OwnerSubject, report.WorkerID, report.UploadID, report.ArchiveSHA256,
		report.ReportSHA256, string(report.ReportJSON), report.RequestKey, timestamp(report.CreatedAt), timestamp(report.ExpiresAt)); err != nil {
		return MinecraftPackReport{}, false, errors.New("Minecraft pack report could not be stored")
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return MinecraftPackReport{}, false, errors.New("Minecraft pack report audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftPackReport{}, false, errors.New("Minecraft pack report transaction could not commit")
	}
	return report, true, nil
}

// GetMinecraftPackReport hides foreign-owner, wrong-worker, and expired
// reports behind the same unavailable error. The API layer can page the
// bounded ReportJSON.files array without copying it into job results.
func (s *Store) GetMinecraftPackReport(ctx context.Context, ownerSubject, workerID, reportID string, now time.Time) (MinecraftPackReport, error) {
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(workerID) || !validWorkerJobID(reportID) || now.IsZero() {
		return MinecraftPackReport{}, ErrWorkerJobUnavailable
	}
	report, err := scanMinecraftPackReport(s.db.QueryRowContext(ctx, `SELECT report_id,owner_subject,worker_id,upload_id,archive_sha256,report_sha256,report_json,request_key,created_at,expires_at
		FROM minecraft_pack_reports WHERE report_id=? AND owner_subject=? AND worker_id=? AND expires_at>?`,
		reportID, ownerSubject, workerID, timestamp(now.UTC())))
	if err != nil {
		return MinecraftPackReport{}, ErrWorkerJobUnavailable
	}
	return report, nil
}

// CreateMinecraftPackSelection records a canonical, immutable set of exact
// optional paths, bound to the report and archive digests and upload owner.
func (s *Store) CreateMinecraftPackSelection(ctx context.Context, selection MinecraftPackSelection, event AuditEvent) (MinecraftPackSelection, bool, error) {
	paths, payload, digest, err := canonicalMinecraftPackSelection(selection.SelectedOptionalPaths)
	if err != nil || !validMinecraftPackSelectionMetadata(selection) || !validWorkerJobAudit(event, selection.OwnerSubject, selection.ID, "minecraft.pack.selection.create") {
		return MinecraftPackSelection{}, false, errors.New("Minecraft pack selection fields are invalid")
	}
	selection.SelectedOptionalPaths, selection.SelectionSHA256 = paths, digest
	now := time.Now().UTC()
	if selection.CreatedAt.IsZero() {
		selection.CreatedAt = now
	}
	if !validPackExpiry(selection.CreatedAt, selection.ExpiresAt, now) {
		return MinecraftPackSelection{}, false, ErrWorkerJobConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftPackSelection{}, false, errors.New("Minecraft pack selection transaction could not start")
	}
	defer tx.Rollback()
	worker, err := scanWorker(tx.QueryRowContext(ctx, `SELECT worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at,last_seen_at
		FROM homeos_workers WHERE worker_id=?`, selection.WorkerID))
	if err != nil || worker.OwnerSubject != selection.OwnerSubject || worker.State != "active" {
		return MinecraftPackSelection{}, false, ErrWorkerJobUnavailable
	}
	if !workerSupportsMinecraftPackImport(worker) {
		return MinecraftPackSelection{}, false, ErrWorkerJobIncompatible
	}
	if active, err := hasActiveWorkerOwner(ctx, tx, selection.OwnerSubject, now); err != nil || !active {
		return MinecraftPackSelection{}, false, ErrWorkerJobUnavailable
	}
	upload, err := scanMinecraftPackUpload(tx.QueryRowContext(ctx, `SELECT upload_id,owner_subject,worker_id,request_key,archive_sha256,archive_size,created_at,expires_at
		FROM minecraft_pack_uploads WHERE upload_id=? AND owner_subject=? AND worker_id=? AND archive_sha256=? AND expires_at>?`,
		selection.UploadID, selection.OwnerSubject, selection.WorkerID, selection.ArchiveSHA256, timestamp(now)))
	if err != nil || selection.ExpiresAt.After(upload.ExpiresAt) {
		return MinecraftPackSelection{}, false, ErrWorkerJobUnavailable
	}
	report, err := scanMinecraftPackReport(tx.QueryRowContext(ctx, `SELECT report_id,owner_subject,worker_id,upload_id,archive_sha256,report_sha256,report_json,request_key,created_at,expires_at
		FROM minecraft_pack_reports WHERE report_id=? AND owner_subject=? AND worker_id=? AND upload_id=? AND archive_sha256=? AND report_sha256=? AND expires_at>?`,
		selection.ReportID, selection.OwnerSubject, selection.WorkerID, selection.UploadID, selection.ArchiveSHA256, selection.ReportSHA256, timestamp(now)))
	if err != nil || selection.ExpiresAt.After(report.ExpiresAt) {
		return MinecraftPackSelection{}, false, ErrWorkerJobUnavailable
	}
	var old MinecraftPackSelection
	old, err = scanMinecraftPackSelection(tx.QueryRowContext(ctx, `SELECT selection_id,owner_subject,worker_id,upload_id,archive_sha256,report_id,report_sha256,selection_sha256,selected_optional_paths_json,request_key,created_at,expires_at
		FROM minecraft_pack_selections WHERE owner_subject=? AND request_key=?`, selection.OwnerSubject, selection.RequestKey))
	if err == nil {
		if old.WorkerID != selection.WorkerID || old.UploadID != selection.UploadID || old.ArchiveSHA256 != selection.ArchiveSHA256 ||
			old.ReportID != selection.ReportID || old.ReportSHA256 != selection.ReportSHA256 || old.SelectionSHA256 != selection.SelectionSHA256 {
			return MinecraftPackSelection{}, false, ErrWorkerJobConflict
		}
		return old, false, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return MinecraftPackSelection{}, false, errors.New("Minecraft pack selection idempotency key could not be checked")
	}
	selection.CreatedAt = now
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_pack_selections(selection_id,owner_subject,worker_id,upload_id,archive_sha256,report_id,report_sha256,selection_sha256,selected_optional_paths_json,request_key,created_at,expires_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, selection.ID, selection.OwnerSubject, selection.WorkerID, selection.UploadID,
		selection.ArchiveSHA256, selection.ReportID, selection.ReportSHA256, selection.SelectionSHA256, string(payload), selection.RequestKey,
		timestamp(selection.CreatedAt), timestamp(selection.ExpiresAt)); err != nil {
		return MinecraftPackSelection{}, false, errors.New("Minecraft pack selection could not be stored")
	}
	if err := insertWorkerAudit(ctx, tx, event); err != nil {
		return MinecraftPackSelection{}, false, errors.New("Minecraft pack selection audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftPackSelection{}, false, errors.New("Minecraft pack selection transaction could not commit")
	}
	return selection, true, nil
}

func (s *Store) GetMinecraftPackSelection(ctx context.Context, ownerSubject, workerID, selectionID string, now time.Time) (MinecraftPackSelection, error) {
	if !validWorkerOwner(ownerSubject) || !validRecoveryDeviceID(workerID) || !validWorkerJobID(selectionID) || now.IsZero() {
		return MinecraftPackSelection{}, ErrWorkerJobUnavailable
	}
	selection, err := scanMinecraftPackSelection(s.db.QueryRowContext(ctx, `SELECT selection_id,owner_subject,worker_id,upload_id,archive_sha256,report_id,report_sha256,selection_sha256,selected_optional_paths_json,request_key,created_at,expires_at
		FROM minecraft_pack_selections WHERE selection_id=? AND owner_subject=? AND worker_id=? AND expires_at>?`,
		selectionID, ownerSubject, workerID, timestamp(now.UTC())))
	if err != nil {
		return MinecraftPackSelection{}, ErrWorkerJobUnavailable
	}
	return selection, nil
}

// CleanupExpiredMinecraftPackResources deletes expired resources only after
// no retained import job references them. UploadIDs identify deleted blob
// files for immediate removal; RetainedUploadIDs is the complete set of IDs
// still referenced after cleanup, for reconciling orphan files in the spool.
func (s *Store) CleanupExpiredMinecraftPackResources(ctx context.Context, now time.Time) (MinecraftPackCleanup, error) {
	s.workerJobsMu.Lock()
	defer s.workerJobsMu.Unlock()
	if now.IsZero() {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack cleanup time is invalid")
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack cleanup transaction could not start")
	}
	defer tx.Rollback()
	jobRows, err := tx.QueryContext(ctx, `SELECT input_json FROM minecraft_client_jobs WHERE job_type=?`, MinecraftClientImportModrinthPack)
	if err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack job references could not be read")
	}
	usedUploads, usedReports, usedSelections := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for jobRows.Next() {
		var raw []byte
		if err := jobRows.Scan(&raw); err != nil {
			jobRows.Close()
			return MinecraftPackCleanup{}, errors.New("Minecraft pack job reference could not be read")
		}
		input, _, err := validateMinecraftClientPackImportInput(raw)
		if err != nil {
			jobRows.Close()
			return MinecraftPackCleanup{}, errors.New("stored Minecraft pack job reference is invalid")
		}
		usedUploads[input.UploadID], usedReports[input.ReportID], usedSelections[input.SelectionID] = true, true, true
	}
	if err := jobRows.Err(); err != nil {
		jobRows.Close()
		return MinecraftPackCleanup{}, errors.New("Minecraft pack job references could not be iterated")
	}
	if err := jobRows.Close(); err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack job references could not be closed")
	}
	selectionRows, err := tx.QueryContext(ctx, `SELECT selection_id,upload_id,report_id,expires_at FROM minecraft_pack_selections`)
	if err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack selection references could not be read")
	}
	selectionUpload, selectionReport := map[string]string{}, map[string]string{}
	var removeSelections []string
	for selectionRows.Next() {
		var id, uploadID, reportID, expires string
		if err := selectionRows.Scan(&id, &uploadID, &reportID, &expires); err != nil {
			selectionRows.Close()
			return MinecraftPackCleanup{}, errors.New("Minecraft pack selection reference could not be read")
		}
		selectionUpload[id], selectionReport[id] = uploadID, reportID
		expiry, parseErr := parseTimestamp(expires)
		if parseErr != nil {
			selectionRows.Close()
			return MinecraftPackCleanup{}, errors.New("Minecraft pack selection expiry is invalid")
		}
		if !usedSelections[id] && !expiry.After(now) {
			removeSelections = append(removeSelections, id)
		}
	}
	if err := selectionRows.Err(); err != nil {
		selectionRows.Close()
		return MinecraftPackCleanup{}, errors.New("Minecraft pack selection references could not be iterated")
	}
	if err := selectionRows.Close(); err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack selection references could not be closed")
	}
	removedSelection := make(map[string]bool, len(removeSelections))
	for _, id := range removeSelections {
		if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_pack_selections WHERE selection_id=?`, id); err != nil {
			return MinecraftPackCleanup{}, errors.New("expired Minecraft pack selection could not be deleted")
		}
		removedSelection[id] = true
	}
	remainingReportRefs := make(map[string]bool)
	remainingUploadRefs := make(map[string]bool)
	for id, reportID := range selectionReport {
		if !removedSelection[id] {
			remainingReportRefs[reportID] = true
			remainingUploadRefs[selectionUpload[id]] = true
		}
	}
	reportRows, err := tx.QueryContext(ctx, `SELECT report_id,upload_id,expires_at FROM minecraft_pack_reports`)
	if err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack reports could not be read")
	}
	var removeReports []string
	reportUpload := map[string]string{}
	for reportRows.Next() {
		var id, uploadID, expires string
		if err := reportRows.Scan(&id, &uploadID, &expires); err != nil {
			reportRows.Close()
			return MinecraftPackCleanup{}, errors.New("Minecraft pack report reference could not be read")
		}
		reportUpload[id] = uploadID
		expiry, parseErr := parseTimestamp(expires)
		if parseErr != nil {
			reportRows.Close()
			return MinecraftPackCleanup{}, errors.New("Minecraft pack report expiry is invalid")
		}
		if !usedReports[id] && !remainingReportRefs[id] && !expiry.After(now) {
			removeReports = append(removeReports, id)
		}
	}
	if err := reportRows.Err(); err != nil {
		reportRows.Close()
		return MinecraftPackCleanup{}, errors.New("Minecraft pack reports could not be iterated")
	}
	if err := reportRows.Close(); err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack reports could not be closed")
	}
	removedReport := make(map[string]bool, len(removeReports))
	for _, id := range removeReports {
		if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_pack_reports WHERE report_id=?`, id); err != nil {
			return MinecraftPackCleanup{}, errors.New("expired Minecraft pack report could not be deleted")
		}
		removedReport[id] = true
	}
	for id, uploadID := range reportUpload {
		if !removedReport[id] {
			remainingUploadRefs[uploadID] = true
		}
	}
	uploadRows, err := tx.QueryContext(ctx, `SELECT upload_id,expires_at FROM minecraft_pack_uploads`)
	if err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack uploads could not be read")
	}
	var removeUploads []string
	for uploadRows.Next() {
		var id, expires string
		if err := uploadRows.Scan(&id, &expires); err != nil {
			uploadRows.Close()
			return MinecraftPackCleanup{}, errors.New("Minecraft pack upload reference could not be read")
		}
		expiry, parseErr := parseTimestamp(expires)
		if parseErr != nil {
			uploadRows.Close()
			return MinecraftPackCleanup{}, errors.New("Minecraft pack upload expiry is invalid")
		}
		if !usedUploads[id] && !remainingUploadRefs[id] && !expiry.After(now) {
			removeUploads = append(removeUploads, id)
		}
	}
	if err := uploadRows.Err(); err != nil {
		uploadRows.Close()
		return MinecraftPackCleanup{}, errors.New("Minecraft pack uploads could not be iterated")
	}
	if err := uploadRows.Close(); err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack uploads could not be closed")
	}
	for _, id := range removeUploads {
		if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_pack_uploads WHERE upload_id=?`, id); err != nil {
			return MinecraftPackCleanup{}, errors.New("expired Minecraft pack upload could not be deleted")
		}
	}
	retainedRows, err := tx.QueryContext(ctx, `SELECT upload_id FROM minecraft_pack_uploads ORDER BY upload_id`)
	if err != nil {
		return MinecraftPackCleanup{}, errors.New("retained Minecraft pack uploads could not be listed")
	}
	var retainedUploads []string
	for retainedRows.Next() {
		var id string
		if err := retainedRows.Scan(&id); err != nil {
			retainedRows.Close()
			return MinecraftPackCleanup{}, errors.New("retained Minecraft pack upload could not be read")
		}
		retainedUploads = append(retainedUploads, id)
	}
	if err := retainedRows.Err(); err != nil {
		retainedRows.Close()
		return MinecraftPackCleanup{}, errors.New("retained Minecraft pack uploads could not be iterated")
	}
	if err := retainedRows.Close(); err != nil {
		return MinecraftPackCleanup{}, errors.New("retained Minecraft pack uploads could not be closed")
	}
	cleanup := MinecraftPackCleanup{UploadIDs: removeUploads, RetainedUploadIDs: retainedUploads, ReportIDs: removeReports, SelectionIDs: removeSelections}
	if err := tx.Commit(); err != nil {
		return MinecraftPackCleanup{}, errors.New("Minecraft pack cleanup transaction could not commit")
	}
	return cleanup, nil
}

func validMinecraftPackUpload(upload MinecraftPackUpload) bool {
	return validWorkerJobID(upload.ID) && validWorkerOwner(upload.OwnerSubject) && validRecoveryDeviceID(upload.WorkerID) &&
		validWorkerText(upload.RequestKey, 128) && strings.TrimSpace(upload.RequestKey) == upload.RequestKey &&
		validWorkerCodeHash(upload.ArchiveSHA256) && upload.ArchiveSize > 0 && upload.ArchiveSize <= MaxMinecraftPackArchiveBytes
}

func validMinecraftPackSelectionMetadata(selection MinecraftPackSelection) bool {
	return validWorkerJobID(selection.ID) && validWorkerOwner(selection.OwnerSubject) && validRecoveryDeviceID(selection.WorkerID) &&
		validWorkerJobID(selection.UploadID) && validWorkerCodeHash(selection.ArchiveSHA256) && validWorkerJobID(selection.ReportID) &&
		validWorkerCodeHash(selection.ReportSHA256) && validWorkerText(selection.RequestKey, 128) && strings.TrimSpace(selection.RequestKey) == selection.RequestKey
}

func validPackExpiry(createdAt, expiresAt, now time.Time) bool {
	createdAt, expiresAt = createdAt.UTC(), expiresAt.UTC()
	return !createdAt.IsZero() && !expiresAt.IsZero() && !expiresAt.Before(createdAt) && expiresAt.After(now) &&
		expiresAt.Sub(now) <= MinecraftPackResourceMaxLifetime
}

func canonicalMinecraftPackSelection(paths []string) ([]string, []byte, string, error) {
	if len(paths) > MaxMinecraftPackOptionalPaths {
		return nil, nil, "", errors.New("optional path count exceeds the supported limit")
	}
	canonical := make([]string, len(paths))
	copy(canonical, paths)
	sort.Strings(canonical)
	for i, path := range canonical {
		if !validPackOptionalPath(path) || i > 0 && path == canonical[i-1] {
			return nil, nil, "", errors.New("optional path is invalid or repeated")
		}
	}
	payload, err := json.Marshal(minecraftPackOptionalSelection{SelectedOptionalPaths: canonical})
	if err != nil || len(payload) > MaxMinecraftPackSelectionBytes {
		return nil, nil, "", errors.New("optional path selection exceeds the supported size")
	}
	digest := sha256.Sum256(payload)
	return canonical, payload, hex.EncodeToString(digest[:]), nil
}

func validPackOptionalPath(value string) bool {
	if value == "" || len(value) > MaxMinecraftPackPathBytes || !utf8.ValidString(value) || strings.HasPrefix(value, "/") ||
		strings.ContainsAny(value, "\\:\x00<>\"|?*") || strings.Contains(value, "//") || strings.HasSuffix(value, ".") || strings.HasSuffix(value, " ") {
		return false
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
	}
	return true
}

func validateMinecraftClientPackImportInput(raw json.RawMessage) (minecraftClientPackImportInput, json.RawMessage, error) {
	var input minecraftClientPackImportInput
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobInputBytes || decodeStrictJSON(raw, &input) != nil ||
		!profileIDValid(input.InstanceID) || input.ExpectedUpdatedAt.IsZero() || input.ExpectedUpdatedAt.Location() != time.UTC ||
		input.Instance.CreatedAt.Location() != time.UTC || input.Instance.UpdatedAt.Location() != time.UTC ||
		input.Instance.Migration != nil && input.Instance.Migration.ImportedAt.Location() != time.UTC ||
		input.Instance.ID != input.InstanceID || !input.ExpectedUpdatedAt.Equal(input.Instance.UpdatedAt) || input.Instance.Validate() != nil ||
		!validWorkerJobID(input.UploadID) || !validWorkerCodeHash(input.ArchiveSHA256) || !validWorkerJobID(input.ReportID) ||
		!validWorkerCodeHash(input.ReportSHA256) || !validWorkerJobID(input.SelectionID) || !validWorkerCodeHash(input.SelectionSHA256) {
		return minecraftClientPackImportInput{}, nil, errors.New("Minecraft Modrinth pack import input is invalid")
	}
	canonical, err := json.Marshal(input)
	if err != nil || len(canonical) > MaxMinecraftClientJobInputBytes {
		return minecraftClientPackImportInput{}, nil, errors.New("Minecraft Modrinth pack import input is invalid")
	}
	return input, canonical, nil
}

func validateMinecraftClientPackImportResult(raw json.RawMessage, input minecraftClientPackImportInput) (minecraftClientPackImportResult, json.RawMessage, error) {
	var result minecraftClientPackImportResult
	if len(raw) == 0 || len(raw) > MaxMinecraftClientJobResultBytes || decodeStrictJSON(raw, &result) != nil ||
		result.InstanceID != input.InstanceID || result.ArchiveSHA256 != input.ArchiveSHA256 || result.ReportID != input.ReportID ||
		result.SelectionSHA256 != input.SelectionSHA256 {
		return minecraftClientPackImportResult{}, nil, errors.New("Minecraft Modrinth pack import result is invalid")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return minecraftClientPackImportResult{}, nil, errors.New("Minecraft Modrinth pack import result is invalid")
	}
	switch result.Status {
	case "imported":
		completedAt, err := time.Parse(time.RFC3339Nano, result.CompletedAt)
		if err != nil || !completedAt.Equal(completedAt.UTC()) || result.Files < 0 || result.Files > MaxMinecraftPackImportedFiles ||
			result.Bytes < 0 || result.Bytes > MaxMinecraftPackImportedBytes || result.ErrorCode != "" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "archiveSha256", "reportId", "selectionSha256", "files", "bytes", "completedAt") {
			return minecraftClientPackImportResult{}, nil, errors.New("Minecraft Modrinth pack import success result is invalid")
		}
	case "failed", "needs-reconciliation":
		if result.Files != 0 || result.Bytes != 0 || result.CompletedAt != "" || !minecraftPackImportErrorCodes[result.ErrorCode] ||
			result.Status == "needs-reconciliation" && result.ErrorCode != "outcome_uncertain" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "archiveSha256", "reportId", "selectionSha256", "errorCode") {
			return minecraftClientPackImportResult{}, nil, errors.New("Minecraft Modrinth pack import failure result is invalid")
		}
	case "cancelled":
		if result.Files != 0 || result.Bytes != 0 || result.CompletedAt != "" || result.ErrorCode != "" ||
			!hasExactJSONKeys(fields, "status", "instanceId", "archiveSha256", "reportId", "selectionSha256") {
			return minecraftClientPackImportResult{}, nil, errors.New("Minecraft Modrinth pack import cancellation result is invalid")
		}
	default:
		return minecraftClientPackImportResult{}, nil, errors.New("Minecraft Modrinth pack import result status is invalid")
	}
	canonical, err := json.Marshal(result)
	if err != nil || len(canonical) > MaxMinecraftClientJobResultBytes {
		return minecraftClientPackImportResult{}, nil, errors.New("Minecraft Modrinth pack import result is invalid")
	}
	return result, canonical, nil
}

func scanMinecraftPackUpload(row *sql.Row) (MinecraftPackUpload, error) {
	var item MinecraftPackUpload
	var createdAt, expiresAt string
	if err := row.Scan(&item.ID, &item.OwnerSubject, &item.WorkerID, &item.RequestKey, &item.ArchiveSHA256, &item.ArchiveSize, &createdAt, &expiresAt); err != nil {
		return MinecraftPackUpload{}, err
	}
	var err error
	if item.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return MinecraftPackUpload{}, err
	}
	if item.ExpiresAt, err = parseTimestamp(expiresAt); err != nil {
		return MinecraftPackUpload{}, err
	}
	return item, nil
}

func scanMinecraftPackReport(row *sql.Row) (MinecraftPackReport, error) {
	var item MinecraftPackReport
	var reportJSON []byte
	var createdAt, expiresAt string
	if err := row.Scan(&item.ID, &item.OwnerSubject, &item.WorkerID, &item.UploadID, &item.ArchiveSHA256,
		&item.ReportSHA256, &reportJSON, &item.RequestKey, &createdAt, &expiresAt); err != nil {
		return MinecraftPackReport{}, err
	}
	item.ReportJSON = json.RawMessage(reportJSON)
	if len(item.ReportJSON) < 2 || len(item.ReportJSON) > MaxMinecraftPackReportBytes || rejectDuplicateJSONKeys(item.ReportJSON) != nil {
		return MinecraftPackReport{}, errors.New("stored Minecraft pack report is invalid")
	}
	digest := sha256.Sum256(item.ReportJSON)
	if hex.EncodeToString(digest[:]) != item.ReportSHA256 {
		return MinecraftPackReport{}, errors.New("stored Minecraft pack report digest is invalid")
	}
	var err error
	if item.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return MinecraftPackReport{}, err
	}
	if item.ExpiresAt, err = parseTimestamp(expiresAt); err != nil {
		return MinecraftPackReport{}, err
	}
	return item, nil
}

func scanMinecraftPackSelection(row *sql.Row) (MinecraftPackSelection, error) {
	var item MinecraftPackSelection
	var pathsJSON, createdAt, expiresAt string
	if err := row.Scan(&item.ID, &item.OwnerSubject, &item.WorkerID, &item.UploadID, &item.ArchiveSHA256, &item.ReportID,
		&item.ReportSHA256, &item.SelectionSHA256, &pathsJSON, &item.RequestKey, &createdAt, &expiresAt); err != nil {
		return MinecraftPackSelection{}, err
	}
	var payload minecraftPackOptionalSelection
	if err := decodeStrictJSON([]byte(pathsJSON), &payload); err != nil {
		return MinecraftPackSelection{}, err
	}
	paths, canonicalJSON, digest, err := canonicalMinecraftPackSelection(payload.SelectedOptionalPaths)
	if err != nil || string(canonicalJSON) != pathsJSON || digest != item.SelectionSHA256 {
		return MinecraftPackSelection{}, fmt.Errorf("stored Minecraft pack selection is invalid")
	}
	item.SelectedOptionalPaths = paths
	if item.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return MinecraftPackSelection{}, err
	}
	if item.ExpiresAt, err = parseTimestamp(expiresAt); err != nil {
		return MinecraftPackSelection{}, err
	}
	return item, nil
}

func (s *Store) validateMinecraftPackImportBinding(ctx context.Context, tx *sql.Tx, owner, worker string, input minecraftClientPackImportInput, now time.Time) error {
	var expiresAt string
	if err := tx.QueryRowContext(ctx, `SELECT expires_at FROM minecraft_pack_uploads
		WHERE upload_id=? AND owner_subject=? AND worker_id=? AND archive_sha256=?`,
		input.UploadID, owner, worker, input.ArchiveSHA256).Scan(&expiresAt); err != nil {
		return ErrWorkerJobUnavailable
	}
	uploadExpiry, err := parseTimestamp(expiresAt)
	if err != nil || !uploadExpiry.After(now) {
		return ErrWorkerJobUnavailable
	}
	selection, err := scanMinecraftPackSelection(tx.QueryRowContext(ctx, `SELECT selection_id,owner_subject,worker_id,upload_id,archive_sha256,report_id,report_sha256,selection_sha256,selected_optional_paths_json,request_key,created_at,expires_at
		FROM minecraft_pack_selections WHERE selection_id=? AND owner_subject=? AND worker_id=? AND upload_id=? AND archive_sha256=? AND report_id=? AND report_sha256=? AND selection_sha256=? AND expires_at>?`,
		input.SelectionID, owner, worker, input.UploadID, input.ArchiveSHA256, input.ReportID, input.ReportSHA256, input.SelectionSHA256, timestamp(now)))
	if err != nil || !selection.ExpiresAt.After(now) || selection.ExpiresAt.After(uploadExpiry) {
		return ErrWorkerJobUnavailable
	}
	var reportExpiry string
	if err := tx.QueryRowContext(ctx, `SELECT expires_at FROM minecraft_pack_reports WHERE report_id=? AND owner_subject=? AND worker_id=? AND upload_id=? AND archive_sha256=? AND report_sha256=?`,
		input.ReportID, owner, worker, input.UploadID, input.ArchiveSHA256, input.ReportSHA256).Scan(&reportExpiry); err != nil {
		return ErrWorkerJobUnavailable
	}
	reportExpiryAt, err := parseTimestamp(reportExpiry)
	if err != nil || !reportExpiryAt.After(now) || selection.ExpiresAt.After(reportExpiryAt) {
		return ErrWorkerJobUnavailable
	}
	return nil
}

func workerSupportsMinecraftPackImport(worker Worker) bool {
	if !workerSupportsMinecraftClient(worker) {
		return false
	}
	for _, capability := range worker.Capabilities {
		if capability == MinecraftPackImportWorkerCapability {
			return true
		}
	}
	return false
}
