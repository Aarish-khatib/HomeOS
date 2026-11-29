package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"homeos/internal/auth"
	"homeos/internal/manifest"
	"homeos/internal/minecraft/profile"
	"homeos/internal/store"
)

const minecraftPackWorkerResourceRequestLimit = 1024

type minecraftPackWorkerResourceRepository interface {
	GetMinecraftClientJobForWorker(context.Context, string, string, string, string, time.Time) (store.MinecraftClientJob, error)
	GetMinecraftPackUpload(context.Context, string, string, string, time.Time) (store.MinecraftPackUpload, error)
	GetMinecraftPackReport(context.Context, string, string, string, time.Time) (store.MinecraftPackReport, error)
	GetMinecraftPackSelection(context.Context, string, string, string, time.Time) (store.MinecraftPackSelection, error)
}

type minecraftPackImportJobInput struct {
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

type minecraftPackResourceRequest struct {
	LeaseToken string `json:"leaseToken"`
}

// fetchMinecraftPackArchive streams only the archive pinned by the active job.
// The request proof and lease token are never accepted from a URL.
func (s *Server) fetchMinecraftPackArchive(w http.ResponseWriter, r *http.Request) {
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	worker, _, input, ok := s.authorizeMinecraftPackWorkerResource(w, r, workerID, jobID)
	if !ok {
		return
	}
	upload, ok := s.minecraftPackUploadForJob(w, r, worker.OwnerSubject, workerID, input)
	if !ok {
		return
	}
	if s.minecraftPackUploads == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_unavailable", "Minecraft pack storage is unavailable")
		return
	}
	archive, err := s.minecraftPackUploads.Open(upload.ID)
	if err != nil {
		writeError(w, http.StatusNotFound, "minecraft_pack_resource_unavailable", "Minecraft pack archive is unavailable")
		return
	}
	defer archive.Close()
	seeker, ok := archive.(io.Seeker)
	if !ok || upload.ArchiveSize <= 0 || upload.ArchiveSize > store.MaxMinecraftPackArchiveBytes {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_resource_unavailable", "Minecraft pack archive could not be verified")
		return
	}

	// Hash a fixed-size stream before writing headers. This keeps memory bounded
	// and prevents corrupted spool contents from being served as the pinned file.
	digest := sha256.New()
	n, err := io.CopyN(digest, archive, upload.ArchiveSize)
	if err != nil || n != upload.ArchiveSize {
		writeError(w, http.StatusNotFound, "minecraft_pack_resource_unavailable", "Minecraft pack archive is unavailable")
		return
	}
	var extra [1]byte
	if n, err := archive.Read(extra[:]); n != 0 || err != io.EOF || hex.EncodeToString(digest.Sum(nil)) != input.ArchiveSHA256 {
		writeError(w, http.StatusNotFound, "minecraft_pack_resource_unavailable", "Minecraft pack archive is unavailable")
		return
	}
	if _, err := seeker.Seek(0, io.SeekStart); err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_resource_unavailable", "Minecraft pack archive could not be read")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", int64Header(upload.ArchiveSize))
	w.Header().Set("Content-Disposition", `attachment; filename="pack.mrpack"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-HomeOS-Resource-SHA256", input.ArchiveSHA256)
	w.WriteHeader(http.StatusOK)
	if _, err := io.CopyN(w, archive, upload.ArchiveSize); err != nil {
		// Headers may already be on the wire. A truncated response fails the
		// client's expected size/digest validation and is never acknowledged.
		return
	}
}

func (s *Server) fetchMinecraftPackReport(w http.ResponseWriter, r *http.Request) {
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	worker, _, input, ok := s.authorizeMinecraftPackWorkerResource(w, r, workerID, jobID)
	if !ok {
		return
	}
	upload, ok := s.minecraftPackUploadForJob(w, r, worker.OwnerSubject, workerID, input)
	if !ok {
		return
	}
	report, ok := s.minecraftPackReportForJob(w, r, worker.OwnerSubject, workerID, input, upload)
	if !ok {
		return
	}
	if len(report.ReportJSON) == 0 || len(report.ReportJSON) > store.MaxMinecraftPackReportBytes || manifest.ValidateJSON(report.ReportJSON) != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_resource_unavailable", "Minecraft pack report is unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", int64Header(int64(len(report.ReportJSON))))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-HomeOS-Resource-SHA256", input.ReportSHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(report.ReportJSON)
}

func (s *Server) fetchMinecraftPackSelection(w http.ResponseWriter, r *http.Request) {
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	worker, _, input, ok := s.authorizeMinecraftPackWorkerResource(w, r, workerID, jobID)
	if !ok {
		return
	}
	upload, ok := s.minecraftPackUploadForJob(w, r, worker.OwnerSubject, workerID, input)
	if !ok {
		return
	}
	report, ok := s.minecraftPackReportForJob(w, r, worker.OwnerSubject, workerID, input, upload)
	if !ok {
		return
	}
	selection, ok := s.minecraftPackSelectionForJob(w, r, worker.OwnerSubject, workerID, input, upload, report)
	if !ok {
		return
	}
	selectionJSON, err := json.Marshal(struct {
		SelectedOptionalPaths []string `json:"selectedOptionalPaths"`
	}{selection.SelectedOptionalPaths})
	if err != nil || len(selectionJSON) > store.MaxMinecraftPackSelectionBytes || hashBytes(selectionJSON) != input.SelectionSHA256 {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_resource_unavailable", "Minecraft pack selection is unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", int64Header(int64(len(selectionJSON))))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-HomeOS-Resource-SHA256", input.SelectionSHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(selectionJSON)
}

func (s *Server) authorizeMinecraftPackWorkerResource(w http.ResponseWriter, r *http.Request, workerID, jobID string) (store.Worker, store.MinecraftClientJob, minecraftPackImportJobInput, bool) {
	var emptyJob store.MinecraftClientJob
	var emptyInput minecraftPackImportJobInput
	if !deviceIDPattern.MatchString(workerID) || !validMinecraftClientJobPathID(jobID) || r.URL.RawQuery != "" {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, minecraftPackWorkerResourceRequestLimit)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) == 0 || manifest.ValidateJSON(body) != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker pack resource request is invalid")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var request minecraftPackResourceRequest
	if err := decoder.Decode(&request); err != nil || request.LeaseToken == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker pack resource request is invalid")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker pack resource request is invalid")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	tokenBytes, err := base64.RawURLEncoding.Strict().DecodeString(request.LeaseToken)
	if err != nil || len(tokenBytes) != 32 || base64.RawURLEncoding.EncodeToString(tokenBytes) != request.LeaseToken {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker pack resource request is invalid")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	worker, err := s.repo.GetWorkerForAuthentication(r.Context(), workerID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	now := time.Now().UTC()
	proof, err := auth.VerifyDeviceProof(worker.PublicKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
		r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, now)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	repository, ok := s.repo.(minecraftPackWorkerResourceRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_unavailable", "Minecraft pack worker resources are unavailable")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	job, err := repository.GetMinecraftClientJobForWorker(r.Context(), workerID, jobID, proof.RequestID,
		store.HashWorkerLeaseToken(request.LeaseToken), now)
	if errors.Is(err, store.ErrWorkerAuthenticationUnavailable) || errors.Is(err, store.ErrWorkerProofReplay) || errors.Is(err, store.ErrWorkerProofLimit) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	if errors.Is(err, store.ErrWorkerJobUnavailable) || errors.Is(err, store.ErrWorkerJobConflict) {
		writeError(w, http.StatusConflict, "minecraft_pack_resource_unavailable", "Minecraft pack resource is not available for this lease")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_unavailable", "Minecraft pack worker resources are unavailable")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	if job.WorkerID != workerID || job.OwnerSubject != worker.OwnerSubject || job.Type != store.MinecraftClientImportModrinthPack ||
		job.State != "leased" || job.LeaseExpiresAt == nil || !job.LeaseExpiresAt.After(now) {
		writeError(w, http.StatusConflict, "minecraft_pack_resource_unavailable", "Minecraft pack resource is not available for this lease")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	var input minecraftPackImportJobInput
	inputDecoder := json.NewDecoder(bytes.NewReader(job.Input))
	inputDecoder.DisallowUnknownFields()
	if err := inputDecoder.Decode(&input); err != nil || !validMinecraftClientJobPathID(input.InstanceID) || input.Instance.ID != input.InstanceID ||
		input.ExpectedUpdatedAt.IsZero() || !validMinecraftClientJobPathID(input.UploadID) || !validMinecraftClientJobPathID(input.ReportID) ||
		!validMinecraftClientJobPathID(input.SelectionID) || !validPackResourceDigest(input.ArchiveSHA256) || !validPackResourceDigest(input.ReportSHA256) ||
		!validPackResourceDigest(input.SelectionSHA256) {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_resource_unavailable", "Minecraft pack job metadata is unavailable")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	if err := inputDecoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_resource_unavailable", "Minecraft pack job metadata is unavailable")
		return store.Worker{}, emptyJob, emptyInput, false
	}
	return worker, job, input, true
}

func (s *Server) minecraftPackUploadForJob(w http.ResponseWriter, r *http.Request, owner, workerID string, input minecraftPackImportJobInput) (store.MinecraftPackUpload, bool) {
	repository, ok := s.repo.(minecraftPackWorkerResourceRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_unavailable", "Minecraft pack worker resources are unavailable")
		return store.MinecraftPackUpload{}, false
	}
	upload, err := repository.GetMinecraftPackUpload(r.Context(), owner, workerID, input.UploadID, time.Now().UTC())
	if err != nil || upload.OwnerSubject != owner || upload.WorkerID != workerID || upload.ID != input.UploadID ||
		upload.ArchiveSHA256 != input.ArchiveSHA256 || upload.ArchiveSize <= 0 || upload.ArchiveSize > store.MaxMinecraftPackArchiveBytes {
		writeError(w, http.StatusNotFound, "minecraft_pack_resource_unavailable", "Minecraft pack archive is unavailable")
		return store.MinecraftPackUpload{}, false
	}
	return upload, true
}

func (s *Server) minecraftPackReportForJob(w http.ResponseWriter, r *http.Request, owner, workerID string, input minecraftPackImportJobInput, upload store.MinecraftPackUpload) (store.MinecraftPackReport, bool) {
	repository, ok := s.repo.(minecraftPackWorkerResourceRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_unavailable", "Minecraft pack worker resources are unavailable")
		return store.MinecraftPackReport{}, false
	}
	report, err := repository.GetMinecraftPackReport(r.Context(), owner, workerID, input.ReportID, time.Now().UTC())
	if err != nil || report.OwnerSubject != owner || report.WorkerID != workerID || report.ID != input.ReportID || report.UploadID != upload.ID ||
		report.ArchiveSHA256 != upload.ArchiveSHA256 || report.ArchiveSHA256 != input.ArchiveSHA256 || report.ReportSHA256 != input.ReportSHA256 ||
		len(report.ReportJSON) == 0 || len(report.ReportJSON) > store.MaxMinecraftPackReportBytes || hashBytes(report.ReportJSON) != report.ReportSHA256 {
		writeError(w, http.StatusNotFound, "minecraft_pack_resource_unavailable", "Minecraft pack report is unavailable")
		return store.MinecraftPackReport{}, false
	}
	return report, true
}

func (s *Server) minecraftPackSelectionForJob(w http.ResponseWriter, r *http.Request, owner, workerID string, input minecraftPackImportJobInput,
	upload store.MinecraftPackUpload, report store.MinecraftPackReport) (store.MinecraftPackSelection, bool) {
	repository, ok := s.repo.(minecraftPackWorkerResourceRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "minecraft_pack_unavailable", "Minecraft pack worker resources are unavailable")
		return store.MinecraftPackSelection{}, false
	}
	selection, err := repository.GetMinecraftPackSelection(r.Context(), owner, workerID, input.SelectionID, time.Now().UTC())
	if err != nil || selection.OwnerSubject != owner || selection.WorkerID != workerID || selection.ID != input.SelectionID ||
		selection.UploadID != upload.ID || selection.ArchiveSHA256 != input.ArchiveSHA256 || selection.ReportID != report.ID ||
		selection.ReportSHA256 != input.ReportSHA256 || selection.SelectionSHA256 != input.SelectionSHA256 ||
		len(selection.SelectedOptionalPaths) > store.MaxMinecraftPackOptionalPaths {
		writeError(w, http.StatusNotFound, "minecraft_pack_resource_unavailable", "Minecraft pack selection is unavailable")
		return store.MinecraftPackSelection{}, false
	}
	return selection, true
}

func validPackResourceDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

func hashBytes(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func int64Header(value int64) string { return strconv.FormatInt(value, 10) }
