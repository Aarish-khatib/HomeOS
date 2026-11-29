package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/minecraft/mrpack"
	"homeos/internal/minecraft/packstore"
	"homeos/internal/minecraft/profile"
	"homeos/internal/store"
)

const (
	minecraftPackReportDefaultLimit  = 100
	minecraftPackReportMaxLimit      = 250
	minecraftPackSelectionWireLimit  = 1 << 20
	minecraftPackReportPageByteLimit = 1 << 20
)

type minecraftPackRepository interface {
	CreateMinecraftPackUpload(context.Context, store.MinecraftPackUpload, store.AuditEvent) (store.MinecraftPackUpload, bool, error)
	GetMinecraftPackUpload(context.Context, string, string, string, time.Time) (store.MinecraftPackUpload, error)
	CreateMinecraftPackReport(context.Context, store.MinecraftPackReport, store.AuditEvent) (store.MinecraftPackReport, bool, error)
	GetMinecraftPackReport(context.Context, string, string, string, time.Time) (store.MinecraftPackReport, error)
	CreateMinecraftPackSelection(context.Context, store.MinecraftPackSelection, store.AuditEvent) (store.MinecraftPackSelection, bool, error)
	GetMinecraftPackSelection(context.Context, string, string, string, time.Time) (store.MinecraftPackSelection, error)
}

type minecraftPackUploadSummary struct {
	UploadID      string    "json:\"uploadId\""
	ArchiveSHA256 string    "json:\"archiveSha256\""
	ArchiveSize   int64     "json:\"archiveSize\""
	ReportID      string    "json:\"reportId\""
	ReportSHA256  string    "json:\"reportSha256\""
	CreatedAt     time.Time "json:\"createdAt\""
	ExpiresAt     time.Time "json:\"expiresAt\""
}

type minecraftPackSelectionRequest struct {
	ReportID              string   "json:\"reportId\""
	ReportSHA256          string   "json:\"reportSha256\""
	SelectedOptionalPaths []string "json:\"selectedOptionalPaths\""
}

type minecraftPackImportRequest struct {
	UploadID    string         `json:"uploadId"`
	ReportID    string         `json:"reportId"`
	SelectionID string         `json:"selectionId"`
	Name        string         `json:"name,omitempty"`
	Java        profile.Java   `json:"java"`
	Memory      profile.Memory `json:"memory"`
}

type minecraftPackSelectionSummary struct {
	SelectionID           string    "json:\"selectionId\""
	UploadID              string    "json:\"uploadId\""
	ReportID              string    "json:\"reportId\""
	ReportSHA256          string    "json:\"reportSha256\""
	ArchiveSHA256         string    "json:\"archiveSha256\""
	SelectionSHA256       string    "json:\"selectionSha256\""
	SelectedOptionalPaths []string  "json:\"selectedOptionalPaths\""
	CreatedAt             time.Time "json:\"createdAt\""
	ExpiresAt             time.Time "json:\"expiresAt\""
}

type minecraftPackReportPage struct {
	UploadID       string            "json:\"uploadId\""
	ReportID       string            "json:\"reportId\""
	ReportSHA256   string            "json:\"reportSha256\""
	ArchiveSHA256  string            "json:\"archiveSha256\""
	ExpiresAt      time.Time         "json:\"expiresAt\""
	FormatVersion  int               "json:\"formatVersion\""
	Game           string            "json:\"game\""
	VersionID      string            "json:\"versionId\""
	Name           string            "json:\"name\""
	Summary        string            "json:\"summary,omitempty\""
	Dependencies   map[string]string "json:\"dependencies\""
	FileOffset     int               "json:\"fileOffset\""
	FileLimit      int               "json:\"fileLimit\""
	OverrideOffset int               "json:\"overrideOffset\""
	OverrideLimit  int               "json:\"overrideLimit\""
	TotalFiles     int               "json:\"totalFiles\""
	Files          []mrpack.File     "json:\"files\""
	TotalOverrides int               "json:\"totalOverrides\""
	Overrides      []mrpack.Override "json:\"overrides\""
}

func (s *Server) createMinecraftPackUpload(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("workerID")
	if !validMinecraftPackUploadHeaders(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, store.MaxMinecraftPackArchiveBytes)
	session, device, ok := s.authorizeStreamingRequest(w, r, "minecraft", authz.Admin)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey || !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_upload", "A valid worker and Idempotency-Key are required")
		return
	}
	if s.minecraftPackUploads == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_storage_unavailable", "Minecraft pack uploads are unavailable")
		return
	}
	repository, ok := s.repo.(minecraftPackRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_storage_unavailable", "Minecraft pack upload records are unavailable")
		return
	}
	worker, err := s.repo.GetWorkerForAuthentication(r.Context(), workerID)
	if err != nil || worker.OwnerSubject != session.Subject || worker.State != "active" {
		writeError(w, http.StatusNotFound, "worker_not_found", "Worker was not found or is unavailable")
		return
	}
	if !supportsMinecraftPackImport(worker) {
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft pack imports")
		return
	}
	contentLength := r.ContentLength
	contentSHA256 := r.Header.Get("X-HomeOS-Content-SHA256")
	archiveID, err := newMinecraftPackID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_pack_upload_unavailable", "Minecraft pack upload could not be prepared")
		return
	}
	if err := s.minecraftPackUploads.Put(archiveID, r.Body, contentLength, contentSHA256); err != nil {
		writeMinecraftPackUploadError(w, err)
		return
	}
	_, reportJSON, err := inspectMinecraftPackUpload(s.minecraftPackUploads, archiveID, contentLength, contentSHA256)
	if err != nil {
		_ = s.minecraftPackUploads.Delete(archiveID)
		writeError(w, http.StatusUnprocessableEntity, "minecraft_pack_invalid", "The uploaded file is not a valid client Modrinth pack")
		return
	}
	now := time.Now().UTC()
	upload := store.MinecraftPackUpload{ID: archiveID, OwnerSubject: session.Subject, WorkerID: workerID,
		RequestKey: requestKey, ArchiveSHA256: contentSHA256, ArchiveSize: contentLength, ExpiresAt: now.Add(store.MinecraftPackResourceMaxLifetime)}
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.pack.upload.create", Target: archiveID, Result: "success"}
	storedUpload, created, err := repository.CreateMinecraftPackUpload(r.Context(), upload, event)
	if err != nil {
		if errors.Is(err, store.ErrWorkerJobUnavailable) || errors.Is(err, store.ErrWorkerJobIncompatible) ||
			errors.Is(err, store.ErrWorkerJobConflict) || errors.Is(err, store.ErrWorkerJobCapacity) {
			_ = s.minecraftPackUploads.Delete(archiveID)
		}
		switch {
		case errors.Is(err, store.ErrWorkerJobUnavailable):
			writeError(w, http.StatusNotFound, "worker_not_found", "Worker was not found or is unavailable")
		case errors.Is(err, store.ErrWorkerJobIncompatible):
			writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft pack imports")
		case errors.Is(err, store.ErrWorkerJobConflict):
			writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for a different upload")
		case errors.Is(err, store.ErrWorkerJobCapacity):
			writeError(w, http.StatusTooManyRequests, "minecraft_pack_upload_capacity", "Minecraft pack upload storage is at its retention limit")
		default:
			writeError(w, http.StatusServiceUnavailable, "minecraft_pack_upload_unavailable", "Minecraft pack upload could not be recorded")
		}
		return
	}
	if !created && storedUpload.ID != archiveID {
		_ = s.minecraftPackUploads.Delete(archiveID)
		archiveID = storedUpload.ID
		_, reportJSON, err = inspectMinecraftPackUpload(s.minecraftPackUploads, archiveID, storedUpload.ArchiveSize, storedUpload.ArchiveSHA256)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "minecraft_pack_storage_unavailable", "Stored Minecraft pack could not be inspected")
			return
		}
	}
	report, err := s.createOrGetMinecraftPackReport(r, repository, session, device, storedUpload, reportJSON)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_report_unavailable", "Minecraft pack inspection could not be saved")
		return
	}
	status := http.StatusAccepted
	if !created {
		status = http.StatusOK
	}
	writeJSON(w, status, minecraftPackUploadSummary{UploadID: storedUpload.ID, ArchiveSHA256: storedUpload.ArchiveSHA256,
		ArchiveSize: storedUpload.ArchiveSize, ReportID: report.ID, ReportSHA256: report.ReportSHA256,
		CreatedAt: storedUpload.CreatedAt, ExpiresAt: storedUpload.ExpiresAt})
}

func (s *Server) getMinecraftPackReport(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Read, false)
	if !ok {
		return
	}
	workerID, uploadID := r.PathValue("workerID"), r.PathValue("uploadID")
	if !deviceIDPattern.MatchString(workerID) || !validMinecraftPackID(uploadID) {
		writeError(w, http.StatusNotFound, "minecraft_pack_not_found", "Minecraft pack upload was not found")
		return
	}
	repository, ok := s.repo.(minecraftPackRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_report_unavailable", "Minecraft pack reports are unavailable")
		return
	}
	now := time.Now().UTC()
	upload, err := repository.GetMinecraftPackUpload(r.Context(), session.Subject, workerID, uploadID, now)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "minecraft_pack_not_found", "Minecraft pack upload was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_report_unavailable", "Minecraft pack upload could not be loaded")
		return
	}
	report, err := repository.GetMinecraftPackReport(r.Context(), session.Subject, workerID, upload.ID, now)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "minecraft_pack_not_found", "Minecraft pack upload was not found")
		return
	}
	if err != nil || report.UploadID != upload.ID || report.ArchiveSHA256 != upload.ArchiveSHA256 || !validPackReportDigest(report) {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_report_unavailable", "Minecraft pack inspection could not be verified")
		return
	}
	var pack mrpack.Pack
	if decodeStrictPackReport(report.ReportJSON, &pack) != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_report_unavailable", "Minecraft pack inspection could not be read")
		return
	}
	fileOffset, fileLimit, overrideOffset, overrideLimit, ok := minecraftPackPage(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_page", "Report offset or limit is invalid")
		return
	}
	page := minecraftPackReportPage{UploadID: upload.ID, ReportID: report.ID, ReportSHA256: report.ReportSHA256,
		ArchiveSHA256: upload.ArchiveSHA256, ExpiresAt: report.ExpiresAt, FormatVersion: pack.FormatVersion,
		Game: pack.Game, VersionID: pack.VersionID, Name: pack.Name, Summary: pack.Summary, Dependencies: pack.Dependencies,
		FileOffset: fileOffset, FileLimit: fileLimit, OverrideOffset: overrideOffset, OverrideLimit: overrideLimit,
		TotalFiles: len(pack.Files), TotalOverrides: len(pack.Overrides),
		Files: pageSlice(pack.Files, fileOffset, fileLimit), Overrides: pageSlice(pack.Overrides, overrideOffset, overrideLimit)}
	// Individual file records may contain several long upstream download URLs.
	// Shrink a page until its serialized response fits the fixed API response cap.
	for {
		encoded, marshalErr := json.Marshal(page)
		if marshalErr == nil && len(encoded) <= minecraftPackReportPageByteLimit {
			page.FileLimit, page.OverrideLimit = len(page.Files), len(page.Overrides)
			break
		}
		if len(page.Files) == 0 && len(page.Overrides) == 0 {
			writeError(w, http.StatusServiceUnavailable, "minecraft_pack_report_unavailable", "Minecraft pack report page exceeds the response limit")
			return
		}
		if len(page.Files) >= len(page.Overrides) && len(page.Files) > 0 {
			page.Files = page.Files[:len(page.Files)-1]
		} else {
			page.Overrides = page.Overrides[:len(page.Overrides)-1]
		}
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.pack.report.read", report.ID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft pack report access could not be audited")
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) createMinecraftPackSelection(w http.ResponseWriter, r *http.Request) {
	workerID, uploadID := r.PathValue("workerID"), r.PathValue("uploadID")
	r.Body = http.MaxBytesReader(w, r.Body, minecraftPackSelectionWireLimit)
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey || !deviceIDPattern.MatchString(workerID) || !validMinecraftPackID(uploadID) {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_selection", "A valid upload ID and Idempotency-Key are required")
		return
	}
	repository, ok := s.repo.(minecraftPackRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_selection_unavailable", "Minecraft pack selections are unavailable")
		return
	}
	var request minecraftPackSelectionRequest
	if err := decodeJSONBody(w, r, &request); err != nil || request.ReportID != uploadID || !validPackDigest(request.ReportSHA256) {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_selection", "A matching report ID and digest are required")
		return
	}
	now := time.Now().UTC()
	upload, err := repository.GetMinecraftPackUpload(r.Context(), session.Subject, workerID, uploadID, now)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "minecraft_pack_not_found", "Minecraft pack upload was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_selection_unavailable", "Minecraft pack upload could not be loaded")
		return
	}
	report, err := repository.GetMinecraftPackReport(r.Context(), session.Subject, workerID, request.ReportID, now)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "minecraft_pack_not_found", "Minecraft pack upload was not found")
		return
	}
	if err != nil || report.ReportSHA256 != request.ReportSHA256 || report.UploadID != upload.ID ||
		report.ArchiveSHA256 != upload.ArchiveSHA256 || !validPackReportDigest(report) {
		writeError(w, http.StatusConflict, "minecraft_pack_report_changed", "Minecraft pack report changed; inspect it again")
		return
	}
	var pack mrpack.Pack
	if decodeStrictPackReport(report.ReportJSON, &pack) != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_report_unavailable", "Minecraft pack inspection could not be read")
		return
	}
	if _, err := mrpack.SelectFiles(pack, request.SelectedOptionalPaths); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_selection", "Selection contains a path that is not an optional client file")
		return
	}
	selectionID, err := newMinecraftPackID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_pack_selection_unavailable", "Minecraft pack selection could not be prepared")
		return
	}
	expires := upload.ExpiresAt
	if report.ExpiresAt.Before(expires) {
		expires = report.ExpiresAt
	}
	selection := store.MinecraftPackSelection{ID: selectionID, OwnerSubject: session.Subject, WorkerID: workerID,
		UploadID: upload.ID, ArchiveSHA256: upload.ArchiveSHA256, ReportID: report.ID, ReportSHA256: report.ReportSHA256,
		SelectedOptionalPaths: request.SelectedOptionalPaths, RequestKey: requestKey, ExpiresAt: expires}
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.pack.selection.create", Target: selectionID, Result: "success"}
	stored, created, err := repository.CreateMinecraftPackSelection(r.Context(), selection, event)
	switch {
	case errors.Is(err, store.ErrWorkerJobUnavailable):
		writeError(w, http.StatusNotFound, "minecraft_pack_not_found", "Minecraft pack upload was not found")
		return
	case errors.Is(err, store.ErrWorkerJobIncompatible):
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft pack imports")
		return
	case errors.Is(err, store.ErrWorkerJobConflict):
		writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for a different selection")
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_selection_unavailable", "Minecraft pack selection could not be saved")
		return
	}
	status := http.StatusCreated
	if !created {
		status = http.StatusOK
	}
	writeJSON(w, status, publicMinecraftPackSelection(stored))
}

func (s *Server) createMinecraftPackImportJob(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("workerID")
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey || !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_import", "A valid worker ID and Idempotency-Key are required")
		return
	}
	if s.minecraftProfiles == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	repository, ok := s.repo.(minecraftPackRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_import_unavailable", "Minecraft pack records are unavailable")
		return
	}
	var request minecraftPackImportRequest
	if err := decodeJSONBody(w, r, &request); err != nil || !validMinecraftPackID(request.UploadID) ||
		request.ReportID != request.UploadID || !validMinecraftPackID(request.SelectionID) ||
		request.Java.Validate() != nil || request.Memory.MinimumMiB < 512 || request.Memory.MaximumMiB < request.Memory.MinimumMiB || request.Memory.MaximumMiB > 32768 {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_import", "A valid upload, report, selection, Java runtime, and memory range are required")
		return
	}
	worker, err := s.repo.GetWorkerForAuthentication(r.Context(), workerID)
	if err != nil || worker.OwnerSubject != session.Subject || worker.State != "active" {
		writeError(w, http.StatusNotFound, "worker_not_found", "Worker was not found or is unavailable")
		return
	}
	if !supportsMinecraftPackImport(worker) {
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft pack imports")
		return
	}
	now := time.Now().UTC()
	upload, err := repository.GetMinecraftPackUpload(r.Context(), session.Subject, workerID, request.UploadID, now)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "minecraft_pack_not_found", "Minecraft pack upload was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_import_unavailable", "Minecraft pack upload could not be loaded")
		return
	}
	report, err := repository.GetMinecraftPackReport(r.Context(), session.Subject, workerID, request.ReportID, now)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "minecraft_pack_not_found", "Minecraft pack report was not found")
		return
	}
	if err != nil || report.UploadID != upload.ID || report.ArchiveSHA256 != upload.ArchiveSHA256 || !validPackReportDigest(report) {
		writeError(w, http.StatusConflict, "minecraft_pack_report_changed", "Minecraft pack report changed; inspect it again")
		return
	}
	selection, err := repository.GetMinecraftPackSelection(r.Context(), session.Subject, workerID, request.SelectionID, now)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "minecraft_pack_not_found", "Minecraft pack selection was not found")
		return
	}
	if err != nil || selection.UploadID != upload.ID || selection.ArchiveSHA256 != upload.ArchiveSHA256 ||
		selection.ReportID != report.ID || selection.ReportSHA256 != report.ReportSHA256 {
		writeError(w, http.StatusConflict, "minecraft_pack_selection_changed", "Minecraft pack selection changed; review it again")
		return
	}
	var pack mrpack.Pack
	if decodeStrictPackReport(report.ReportJSON, &pack) != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_report_unavailable", "Minecraft pack inspection could not be read")
		return
	}
	if _, err := mrpack.SelectFiles(pack, selection.SelectedOptionalPaths); err != nil {
		writeError(w, http.StatusConflict, "minecraft_pack_selection_changed", "Minecraft pack selection is no longer valid")
		return
	}
	loader, err := minecraftPackLoader(pack.Dependencies)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "minecraft_pack_unsupported", "Minecraft pack declares an unsupported loader configuration")
		return
	}
	name := request.Name
	if name == "" {
		name = pack.Name
	}
	if profile.ValidateName(name) != nil {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_import", "A valid instance name is required")
		return
	}
	instanceID := minecraftPackInstanceID(session.Subject, workerID, requestKey)
	// Derive provenance time from the immutable upload so a retry after queue
	// saturation produces byte-for-byte identical profile metadata.
	migration := &profile.Migration{Source: profile.MigrationModrinth, SourceID: selection.ID,
		ImportedAt: upload.CreatedAt.UTC(), SourceFormat: "mrpack"}
	instance, _, err := s.minecraftProfiles.CreateWithID(instanceID, name, pack.Dependencies["minecraft"], loader, request.Java, request.Memory, migration)
	if err != nil {
		if errors.Is(err, profile.ErrCreateIDConflict) {
			writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for different import settings")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_import", "Minecraft profile settings are invalid")
		}
		return
	}
	input, err := json.Marshal(struct {
		InstanceID        string           `json:"instanceId"`
		ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
		Instance          profile.Instance `json:"instance"`
		UploadID          string           `json:"uploadId"`
		ArchiveSHA256     string           `json:"archiveSha256"`
		ReportID          string           `json:"reportId"`
		ReportSHA256      string           `json:"reportSha256"`
		SelectionID       string           `json:"selectionId"`
		SelectionSHA256   string           `json:"selectionSha256"`
	}{instance.ID, instance.UpdatedAt.UTC(), instance, upload.ID, upload.ArchiveSHA256, report.ID, report.ReportSHA256, selection.ID, selection.SelectionSHA256})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_pack_import_unavailable", "Minecraft pack import could not be prepared")
		return
	}
	rawJobID := make([]byte, 24)
	if _, err := rand.Read(rawJobID); err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_pack_import_unavailable", "Minecraft pack import could not be created")
		return
	}
	jobID := base64.RawURLEncoding.EncodeToString(rawJobID)
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.client.job.create", Target: jobID, Result: "success"}
	job, err := s.repo.CreateMinecraftClientJob(r.Context(), store.MinecraftClientJob{ID: jobID, OwnerSubject: session.Subject,
		WorkerID: workerID, RequestKey: requestKey, Type: store.MinecraftClientImportModrinthPack, Input: input}, event)
	switch {
	case errors.Is(err, store.ErrWorkerJobUnavailable):
		writeError(w, http.StatusNotFound, "worker_not_found", "Worker was not found or is unavailable")
		return
	case errors.Is(err, store.ErrWorkerJobIncompatible):
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft pack imports")
		return
	case errors.Is(err, store.ErrWorkerJobConflict):
		writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for a different import")
		return
	case errors.Is(err, store.ErrWorkerJobCapacity):
		writeError(w, http.StatusTooManyRequests, "minecraft_client_job_capacity", "Minecraft import queue is full")
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_import_unavailable", "Minecraft pack import could not be created")
		return
	}
	status := http.StatusAccepted
	if job.ID != jobID {
		status = http.StatusOK
	}
	writeJSON(w, status, publicMinecraftClientJob(job))
}

func minecraftPackLoader(dependencies map[string]string) (profile.Loader, error) {
	if dependencies["minecraft"] == "" {
		return profile.Loader{}, errors.New("Minecraft version is missing")
	}
	loader := profile.Loader{Kind: profile.LoaderVanilla}
	for key, kind := range map[string]profile.LoaderKind{"fabric-loader": profile.LoaderFabric, "forge": profile.LoaderForge,
		"neoforge": profile.LoaderNeoForge, "quilt-loader": profile.LoaderQuilt} {
		if version, ok := dependencies[key]; ok {
			if loader.Kind != profile.LoaderVanilla || version == "" {
				return profile.Loader{}, errors.New("pack declares multiple or invalid loaders")
			}
			loader = profile.Loader{Kind: kind, Version: version}
		}
	}
	for key := range dependencies {
		if key != "minecraft" && key != "fabric-loader" && key != "forge" && key != "neoforge" && key != "quilt-loader" {
			return profile.Loader{}, errors.New("pack declares an unsupported dependency")
		}
	}
	return loader, loader.Validate()
}

func minecraftPackInstanceID(owner, worker, requestKey string) string {
	digest := sha256.Sum256([]byte("minecraft-pack-profile-v1\n" + owner + "\n" + worker + "\n" + requestKey))
	return hex.EncodeToString(digest[:16])
}

func (s *Server) createOrGetMinecraftPackReport(r *http.Request, repository minecraftPackRepository,
	session auth.Session, device store.Device, upload store.MinecraftPackUpload, reportJSON json.RawMessage) (store.MinecraftPackReport, error) {
	report := store.MinecraftPackReport{ID: upload.ID, OwnerSubject: session.Subject, WorkerID: upload.WorkerID,
		UploadID: upload.ID, ArchiveSHA256: upload.ArchiveSHA256, ReportJSON: reportJSON,
		RequestKey: "pack-report-" + upload.ID, ExpiresAt: upload.ExpiresAt}
	event := store.AuditEvent{RequestID: "pack-report-" + upload.ID, ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.pack.report.create", Target: upload.ID, Result: "success"}
	stored, _, err := repository.CreateMinecraftPackReport(r.Context(), report, event)
	return stored, err
}

func validMinecraftPackUploadHeaders(w http.ResponseWriter, r *http.Request) bool {
	lengthValues := r.Header.Values("Content-Length")
	digestValues := r.Header.Values("X-HomeOS-Content-SHA256")
	contentTypes := r.Header.Values("Content-Type")
	if r.ContentLength > store.MaxMinecraftPackArchiveBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "minecraft_pack_too_large", "Minecraft pack exceeds the archive size limit")
		return false
	}
	if len(lengthValues) != 1 || len(digestValues) != 1 || len(contentTypes) != 1 ||
		r.ContentLength <= 0 || lengthValues[0] != strconv.FormatInt(r.ContentLength, 10) || !validPackDigest(digestValues[0]) {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_pack_upload", "Upload length, digest, or content type is invalid")
		return false
	}
	mediaType, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || (mediaType != "application/octet-stream" && mediaType != "application/x-modrinth-modpack+zip") || len(params) != 0 {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_minecraft_pack_media_type", "Upload must use the Modrinth pack or generic binary media type")
		return false
	}
	return true
}

func writeMinecraftPackUploadError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, packstore.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "minecraft_pack_too_large", "Minecraft pack exceeds the archive size limit")
	case errors.Is(err, packstore.ErrSizeMismatch), errors.Is(err, packstore.ErrDigestMismatch):
		writeError(w, http.StatusBadRequest, "minecraft_pack_digest_mismatch", "Uploaded bytes did not match the signed length and digest")
	default:
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_upload_unavailable", "Minecraft pack could not be stored")
	}
}

func inspectMinecraftPackUpload(uploads interface {
	Open(string) (io.ReadCloser, error)
}, id string, size int64, expectedDigest string) (mrpack.Pack, json.RawMessage, error) {
	opened, err := uploads.Open(id)
	if err != nil {
		return mrpack.Pack{}, nil, err
	}
	defer opened.Close()
	archive, ok := opened.(interface {
		io.Reader
		io.ReaderAt
		io.Seeker
	})
	if !ok {
		return mrpack.Pack{}, nil, errors.New("pack archive handle does not support bounded random access")
	}
	hash := sha256.New()
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return mrpack.Pack{}, nil, err
	}
	count, err := io.Copy(hash, io.LimitReader(archive, store.MaxMinecraftPackArchiveBytes+1))
	if err != nil || count != size || count > store.MaxMinecraftPackArchiveBytes || hex.EncodeToString(hash.Sum(nil)) != expectedDigest {
		return mrpack.Pack{}, nil, errors.New("stored pack archive does not match its immutable metadata")
	}
	pack, err := mrpack.Inspect(archive, size, mrpack.Client)
	if err != nil {
		return mrpack.Pack{}, nil, err
	}
	encoded, err := json.Marshal(pack)
	if err != nil || len(encoded) > store.MaxMinecraftPackReportBytes {
		return mrpack.Pack{}, nil, errors.New("inspected pack report exceeds the supported size")
	}
	return pack, encoded, nil
}

func decodeStrictPackReport(raw json.RawMessage, target *mrpack.Pack) error {
	if len(raw) == 0 || len(raw) > store.MaxMinecraftPackReportBytes {
		return errors.New("pack report size is invalid")
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("pack report contains trailing data")
	}
	return nil
}

func validPackReportDigest(report store.MinecraftPackReport) bool {
	if !validPackDigest(report.ReportSHA256) {
		return false
	}
	digest := sha256.Sum256(report.ReportJSON)
	return hex.EncodeToString(digest[:]) == report.ReportSHA256
}

func minecraftPackPage(r *http.Request) (int, int, int, int, bool) {
	query := r.URL.Query()
	for key, values := range query {
		if (key != "fileOffset" && key != "fileLimit" && key != "overrideOffset" && key != "overrideLimit") || len(values) != 1 {
			return 0, 0, 0, 0, false
		}
	}
	parse := func(offsetKey, limitKey string, maximum int) (int, int, bool) {
		offset, limit := 0, minecraftPackReportDefaultLimit
		var err error
		if value := query.Get(offsetKey); value != "" {
			offset, err = strconv.Atoi(value)
			if err != nil || offset < 0 || offset > maximum {
				return 0, 0, false
			}
		}
		if value := query.Get(limitKey); value != "" {
			limit, err = strconv.Atoi(value)
			if err != nil || limit < 1 || limit > minecraftPackReportMaxLimit {
				return 0, 0, false
			}
		}
		return offset, limit, true
	}
	fileOffset, fileLimit, ok := parse("fileOffset", "fileLimit", mrpack.MaxPackFiles)
	if !ok {
		return 0, 0, 0, 0, false
	}
	overrideOffset, overrideLimit, ok := parse("overrideOffset", "overrideLimit", mrpack.MaxOverrideFiles)
	return fileOffset, fileLimit, overrideOffset, overrideLimit, ok
}

func pageSlice[T any](values []T, offset, limit int) []T {
	if offset >= len(values) {
		return []T{}
	}
	end := min(len(values), offset+limit)
	return values[offset:end]
}

func publicMinecraftPackSelection(selection store.MinecraftPackSelection) minecraftPackSelectionSummary {
	return minecraftPackSelectionSummary{SelectionID: selection.ID, UploadID: selection.UploadID, ReportID: selection.ReportID,
		ReportSHA256: selection.ReportSHA256, ArchiveSHA256: selection.ArchiveSHA256, SelectionSHA256: selection.SelectionSHA256,
		SelectedOptionalPaths: selection.SelectedOptionalPaths, CreatedAt: selection.CreatedAt, ExpiresAt: selection.ExpiresAt}
}

func newMinecraftPackID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate Minecraft pack identifier: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

func validMinecraftPackID(value string) bool {
	if len(value) != 32 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}

func validPackDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}

func supportsMinecraftPackImport(worker store.Worker) bool {
	for _, capability := range worker.Capabilities {
		if capability == store.MinecraftPackImportWorkerCapability {
			return true
		}
	}
	return false
}
