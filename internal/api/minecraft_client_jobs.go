package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/manifest"
	"homeos/internal/minecraft/profile"
	"homeos/internal/store"
)

const minecraftClientJobWireLimit = 72 << 10

type minecraftClientJobRequest struct {
	InstanceID        string    `json:"instanceId"`
	AccountID         string    `json:"accountId"`
	SessionMode       string    `json:"sessionMode"`
	ExpectedUpdatedAt time.Time `json:"expectedUpdatedAt"`
}

type minecraftClientInstallRequest struct {
	InstanceID        string    `json:"instanceId"`
	ExpectedUpdatedAt time.Time `json:"expectedUpdatedAt"`
}

type minecraftClientBackupRequest struct {
	ExpectedUpdatedAt time.Time `json:"expectedUpdatedAt"`
}

type minecraftClientRestoreRequest struct {
	ExpectedUpdatedAt time.Time `json:"expectedUpdatedAt"`
}

func (s *Server) createMinecraftClientBackupJob(w http.ResponseWriter, r *http.Request) {
	s.createMinecraftProfileBackupOrRestoreJob(w, r, false)
}

func (s *Server) createMinecraftClientRestoreJob(w http.ResponseWriter, r *http.Request) {
	s.createMinecraftProfileBackupOrRestoreJob(w, r, true)
}

func (s *Server) createMinecraftProfileBackupOrRestoreJob(w http.ResponseWriter, r *http.Request, restore bool) {
	workerID, instanceID := r.PathValue("workerID"), r.PathValue("instanceID")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey || !deviceIDPattern.MatchString(workerID) || profile.ValidateID(instanceID) != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "A valid worker ID, instance ID, and Idempotency-Key header are required")
		return
	}
	if s.minecraftProfiles == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	var expectedUpdatedAt time.Time
	if restore {
		var request minecraftClientRestoreRequest
		if err := decodeJSONBody(w, r, &request); err != nil || request.ExpectedUpdatedAt.IsZero() {
			writeError(w, http.StatusBadRequest, "invalid_minecraft_client_restore", "A valid profile metadata revision is required")
			return
		}
		expectedUpdatedAt = request.ExpectedUpdatedAt
	} else {
		var request minecraftClientBackupRequest
		if err := decodeJSONBody(w, r, &request); err != nil || request.ExpectedUpdatedAt.IsZero() {
			writeError(w, http.StatusBadRequest, "invalid_minecraft_client_backup", "A valid profile metadata revision is required")
			return
		}
		expectedUpdatedAt = request.ExpectedUpdatedAt
	}
	instance, err := s.minecraftProfiles.Get(instanceID)
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusNotFound, "minecraft_instance_not_found", "Minecraft instance was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata could not be read")
		return
	}
	if !expectedUpdatedAt.Equal(instance.UpdatedAt) {
		writeError(w, http.StatusConflict, "minecraft_instance_changed", "Minecraft instance changed; reload it before requesting a backup or restore")
		return
	}
	jobType := store.MinecraftClientBackupProfile
	var input any = struct {
		InstanceID        string           `json:"instanceId"`
		ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
		Instance          profile.Instance `json:"instance"`
	}{instanceID, instance.UpdatedAt.UTC(), instance}
	sourceBackupJobID := ""
	if restore {
		jobType = store.MinecraftClientRestoreProfile
		sourceBackupJobID = r.PathValue("sourceBackupJobID")
		if !validMinecraftClientJobPathID(sourceBackupJobID) {
			writeError(w, http.StatusBadRequest, "invalid_minecraft_client_restore", "A valid source backup job is required")
			return
		}
		input = struct {
			SourceBackupJobID string           `json:"sourceBackupJobId"`
			InstanceID        string           `json:"instanceId"`
			ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
			Instance          profile.Instance `json:"instance"`
		}{sourceBackupJobID, instanceID, instance.UpdatedAt.UTC(), instance}
	}
	inputJSON, err := json.Marshal(input)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Minecraft profile job could not be prepared")
		return
	}
	rawID := make([]byte, 24)
	if _, err := rand.Read(rawID); err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Minecraft profile job could not be created")
		return
	}
	jobID := base64.RawURLEncoding.EncodeToString(rawID)
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.client.job.create", Target: jobID, Result: "success"}
	newJob := store.MinecraftClientJob{ID: jobID, OwnerSubject: session.Subject, WorkerID: workerID, RequestKey: requestKey, Type: jobType, Input: inputJSON}
	var job store.MinecraftClientJob
	if restore {
		job, err = s.repo.CreateMinecraftClientRestoreJob(r.Context(), newJob, sourceBackupJobID, event)
	} else {
		job, err = s.repo.CreateMinecraftClientJob(r.Context(), newJob, event)
	}
	switch {
	case errors.Is(err, store.ErrWorkerJobUnavailable):
		writeError(w, http.StatusNotFound, "worker_or_backup_not_found", "Worker or eligible backup was not found")
		return
	case errors.Is(err, store.ErrWorkerJobIncompatible):
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft profile backup and restore")
		return
	case errors.Is(err, store.ErrWorkerJobConflict):
		writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for a different profile job")
		return
	case errors.Is(err, store.ErrWorkerJobCapacity):
		writeError(w, http.StatusTooManyRequests, "minecraft_client_job_capacity", "Minecraft client queue is full")
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft profile job could not be created")
		return
	}
	status := http.StatusAccepted
	if job.ID != jobID {
		status = http.StatusOK
	}
	writeJSON(w, status, publicMinecraftClientJob(job))
}

func validMinecraftClientJobPathID(value string) bool {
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

type minecraftClientJobStatus struct {
	JobID           string                            `json:"jobId"`
	WorkerID        string                            `json:"workerId"`
	Type            string                            `json:"type"`
	State           string                            `json:"state"`
	CancelRequested bool                              `json:"cancelRequested"`
	Attempt         int                               `json:"attempt"`
	LeaseExpiresAt  *time.Time                        `json:"leaseExpiresAt,omitempty"`
	Result          json.RawMessage                   `json:"result,omitempty"`
	ErrorCode       string                            `json:"errorCode,omitempty"`
	Progress        *minecraftClientJobProgressStatus `json:"progress,omitempty"`
	CreatedAt       time.Time                         `json:"createdAt"`
	UpdatedAt       time.Time                         `json:"updatedAt"`
}

type minecraftClientJobProgressStatus struct {
	Phase          string    `json:"phase"`
	CompletedFiles *int64    `json:"completedFiles,omitempty"`
	TotalFiles     *int64    `json:"totalFiles,omitempty"`
	CompletedBytes *int64    `json:"completedBytes,omitempty"`
	TotalBytes     *int64    `json:"totalBytes,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

func publicMinecraftClientJob(job store.MinecraftClientJob) minecraftClientJobStatus {
	status := minecraftClientJobStatus{JobID: job.ID, WorkerID: job.WorkerID, Type: job.Type, State: job.State,
		Attempt: job.Attempt, CancelRequested: job.CancelRequested, LeaseExpiresAt: job.LeaseExpiresAt, Result: job.Result, ErrorCode: job.ErrorCode,
		CreatedAt: job.CreatedAt, UpdatedAt: job.UpdatedAt}
	if job.Progress != nil && job.ProgressUpdatedAt != nil {
		status.Progress = &minecraftClientJobProgressStatus{Phase: job.Progress.Phase, CompletedFiles: job.Progress.CompletedFiles,
			TotalFiles: job.Progress.TotalFiles, CompletedBytes: job.Progress.CompletedBytes, TotalBytes: job.Progress.TotalBytes,
			UpdatedAt: *job.ProgressUpdatedAt}
	}
	return status
}

func (s *Server) createMinecraftClientJob(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("workerID")
	r.Body = http.MaxBytesReader(w, r.Body, minecraftClientJobWireLimit)
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey || !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusBadRequest, "invalid_request", "A valid worker ID and Idempotency-Key header are required")
		return
	}
	if s.minecraftProfiles == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	var request minecraftClientJobRequest
	if err := decodeJSONBody(w, r, &request); err != nil ||
		(request.SessionMode != "online" && request.SessionMode != "offline") || strings.TrimSpace(request.AccountID) != request.AccountID ||
		profile.ValidateID(request.InstanceID) != nil || request.ExpectedUpdatedAt.IsZero() {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_client_job", "A valid instance, account ID, and session mode are required")
		return
	}
	instanceID := request.InstanceID
	instance, err := s.minecraftProfiles.Get(instanceID)
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusNotFound, "minecraft_instance_not_found", "Minecraft instance was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata could not be read")
		return
	}
	if !request.ExpectedUpdatedAt.Equal(instance.UpdatedAt) {
		writeError(w, http.StatusConflict, "minecraft_instance_changed", "Minecraft instance changed; reload it before launching")
		return
	}
	input, err := json.Marshal(struct {
		InstanceID        string           `json:"instanceId"`
		AccountID         string           `json:"accountId"`
		SessionMode       string           `json:"sessionMode"`
		ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
		Instance          profile.Instance `json:"instance"`
	}{instanceID, request.AccountID, request.SessionMode, instance.UpdatedAt.UTC(), instance})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Minecraft launch request could not be prepared")
		return
	}
	rawID := make([]byte, 24)
	if _, err := rand.Read(rawID); err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Minecraft launch request could not be created")
		return
	}
	jobID := base64.RawURLEncoding.EncodeToString(rawID)
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.client.job.create", Target: jobID, Result: "success"}
	job, err := s.repo.CreateMinecraftClientJob(r.Context(), store.MinecraftClientJob{ID: jobID, OwnerSubject: session.Subject,
		WorkerID: workerID, RequestKey: requestKey, Type: store.MinecraftClientLaunchExisting, Input: input}, event)
	switch {
	case errors.Is(err, store.ErrWorkerJobUnavailable):
		writeError(w, http.StatusNotFound, "worker_not_found", "Worker was not found or is unavailable")
		return
	case errors.Is(err, store.ErrWorkerJobIncompatible):
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft client launch")
		return
	case errors.Is(err, store.ErrWorkerJobConflict):
		writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for a different launch request")
		return
	case errors.Is(err, store.ErrWorkerJobCapacity):
		writeError(w, http.StatusTooManyRequests, "minecraft_client_job_capacity", "Minecraft launch queue is full")
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft launch request could not be created")
		return
	}
	status := http.StatusAccepted
	if job.ID != jobID {
		status = http.StatusOK
	}
	writeJSON(w, status, publicMinecraftClientJob(job))
}

func (s *Server) createMinecraftClientInstallJob(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("workerID")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey || !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusBadRequest, "invalid_request", "A valid worker ID and Idempotency-Key header are required")
		return
	}
	if s.minecraftProfiles == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	var request minecraftClientInstallRequest
	if err := decodeJSONBody(w, r, &request); err != nil || profile.ValidateID(request.InstanceID) != nil || request.ExpectedUpdatedAt.IsZero() {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_install", "A valid instance ID and metadata revision are required")
		return
	}
	instance, err := s.minecraftProfiles.Get(request.InstanceID)
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusNotFound, "minecraft_instance_not_found", "Minecraft instance was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata could not be read")
		return
	}
	if !request.ExpectedUpdatedAt.Equal(instance.UpdatedAt) {
		writeError(w, http.StatusConflict, "minecraft_instance_changed", "Minecraft instance changed; reload it before installation")
		return
	}
	input, err := json.Marshal(struct {
		InstanceID        string           `json:"instanceId"`
		ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
		Instance          profile.Instance `json:"instance"`
	}{request.InstanceID, instance.UpdatedAt.UTC(), instance})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Minecraft install request could not be prepared")
		return
	}
	rawID := make([]byte, 24)
	if _, err := rand.Read(rawID); err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Minecraft install request could not be created")
		return
	}
	jobID := base64.RawURLEncoding.EncodeToString(rawID)
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.client.job.create", Target: jobID, Result: "success"}
	job, err := s.repo.CreateMinecraftClientJob(r.Context(), store.MinecraftClientJob{ID: jobID, OwnerSubject: session.Subject,
		WorkerID: workerID, RequestKey: requestKey, Type: store.MinecraftClientInstallProfile, Input: input}, event)
	switch {
	case errors.Is(err, store.ErrWorkerJobUnavailable):
		writeError(w, http.StatusNotFound, "worker_not_found", "Worker was not found or is unavailable")
		return
	case errors.Is(err, store.ErrWorkerJobIncompatible):
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft client installation")
		return
	case errors.Is(err, store.ErrWorkerJobConflict):
		writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for a different install request")
		return
	case errors.Is(err, store.ErrWorkerJobCapacity):
		writeError(w, http.StatusTooManyRequests, "minecraft_client_job_capacity", "Minecraft client queue is full")
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft install request could not be created")
		return
	}
	status := http.StatusAccepted
	if job.ID != jobID {
		status = http.StatusOK
	}
	writeJSON(w, status, publicMinecraftClientJob(job))
}

func (s *Server) createMinecraftJavaProvisionJob(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("workerID")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey || !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusBadRequest, "invalid_request", "A valid worker ID and Idempotency-Key header are required")
		return
	}
	if s.minecraftProfiles == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	var request minecraftClientInstallRequest
	if err := decodeJSONBody(w, r, &request); err != nil || profile.ValidateID(request.InstanceID) != nil || request.ExpectedUpdatedAt.IsZero() {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_java_provision", "A valid instance ID and metadata revision are required")
		return
	}
	instance, err := s.minecraftProfiles.Get(request.InstanceID)
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusNotFound, "minecraft_instance_not_found", "Minecraft instance was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata could not be read")
		return
	}
	if !request.ExpectedUpdatedAt.Equal(instance.UpdatedAt) {
		writeError(w, http.StatusConflict, "minecraft_instance_changed", "Minecraft instance changed; reload it before Java provisioning")
		return
	}
	if instance.Java.Source != profile.RuntimeManaged || instance.Java.HomePath != fmt.Sprintf("runtime/java-%d", instance.Java.MajorVersion) ||
		instance.Paths.Runtime != instance.Java.HomePath {
		writeError(w, http.StatusConflict, "minecraft_java_not_managed", "This Minecraft instance does not use a managed Java runtime")
		return
	}
	input, err := json.Marshal(struct {
		InstanceID        string           `json:"instanceId"`
		ExpectedUpdatedAt time.Time        `json:"expectedUpdatedAt"`
		Instance          profile.Instance `json:"instance"`
	}{request.InstanceID, instance.UpdatedAt.UTC(), instance})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Minecraft Java provisioning request could not be prepared")
		return
	}
	rawID := make([]byte, 24)
	if _, err := rand.Read(rawID); err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Minecraft Java provisioning request could not be created")
		return
	}
	jobID := base64.RawURLEncoding.EncodeToString(rawID)
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.client.job.create", Target: jobID, Result: "success"}
	job, err := s.repo.CreateMinecraftClientJob(r.Context(), store.MinecraftClientJob{ID: jobID, OwnerSubject: session.Subject,
		WorkerID: workerID, RequestKey: requestKey, Type: store.MinecraftClientProvisionJava, Input: input}, event)
	switch {
	case errors.Is(err, store.ErrWorkerJobUnavailable):
		writeError(w, http.StatusNotFound, "worker_not_found", "Worker was not found or is unavailable")
		return
	case errors.Is(err, store.ErrWorkerJobIncompatible):
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft Java provisioning")
		return
	case errors.Is(err, store.ErrWorkerJobConflict):
		writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for a different Java provisioning request")
		return
	case errors.Is(err, store.ErrWorkerJobCapacity):
		writeError(w, http.StatusTooManyRequests, "minecraft_client_job_capacity", "Minecraft client queue is full")
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft Java provisioning request could not be created")
		return
	}
	status := http.StatusAccepted
	if job.ID != jobID {
		status = http.StatusOK
	}
	writeJSON(w, status, publicMinecraftClientJob(job))
}

func (s *Server) createMinecraftClientSessionStatusJob(w http.ResponseWriter, r *http.Request) {
	s.createMinecraftClientSessionJob(w, r, store.MinecraftClientStatusSession)
}

func (s *Server) createMinecraftClientSessionStopJob(w http.ResponseWriter, r *http.Request) {
	s.createMinecraftClientSessionJob(w, r, store.MinecraftClientStopSession)
}

func (s *Server) createMinecraftClientSessionJob(w http.ResponseWriter, r *http.Request, jobType string) {
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Minecraft session control requires an empty body")
		return
	}
	workerID, launchJobID := r.PathValue("workerID"), r.PathValue("launchJobID")
	requestKey, validKey := idempotencyKey(r)
	if !validKey || !deviceIDPattern.MatchString(workerID) || !validMinecraftClientJobPathID(launchJobID) {
		writeError(w, http.StatusBadRequest, "invalid_request", "A valid worker, launch job, and Idempotency-Key are required")
		return
	}
	creator, ok := s.repo.(interface {
		CreateMinecraftClientSessionControlJob(context.Context, string, string, string, string, string, string, store.AuditEvent) (store.MinecraftClientJob, error)
	})
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft session control is unavailable")
		return
	}
	rawID := make([]byte, 24)
	if _, err := rand.Read(rawID); err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Minecraft session request could not be created")
		return
	}
	jobID := base64.RawURLEncoding.EncodeToString(rawID)
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.client.job.create", Target: jobID, Result: "success"}
	job, err := creator.CreateMinecraftClientSessionControlJob(r.Context(), session.Subject, workerID, launchJobID, jobID, requestKey, jobType, event)
	switch {
	case errors.Is(err, store.ErrWorkerJobUnavailable):
		writeError(w, http.StatusNotFound, "minecraft_client_session_not_found", "A completed session on this worker was not found")
		return
	case errors.Is(err, store.ErrWorkerJobIncompatible):
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not support Minecraft client sessions")
		return
	case errors.Is(err, store.ErrWorkerJobConflict):
		writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for another Minecraft session operation")
		return
	case errors.Is(err, store.ErrWorkerJobCapacity):
		writeError(w, http.StatusTooManyRequests, "minecraft_client_job_capacity", "Minecraft client queue is full")
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft session request could not be created")
		return
	}
	status := http.StatusAccepted
	if job.ID != jobID {
		status = http.StatusOK
	}
	writeJSON(w, status, publicMinecraftClientJob(job))
}

func (s *Server) getMinecraftClientJob(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Read, false)
	if !ok {
		return
	}
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	if !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusNotFound, "minecraft_client_job_not_found", "Minecraft launch request was not found")
		return
	}
	job, err := s.repo.GetMinecraftClientJob(r.Context(), session.Subject, jobID)
	if errors.Is(err, store.ErrWorkerJobUnavailable) || job.WorkerID != workerID {
		writeError(w, http.StatusNotFound, "minecraft_client_job_not_found", "Minecraft launch request was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft launch status could not be loaded")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.client.job.read", jobID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft launch status access could not be audited")
		return
	}
	writeJSON(w, http.StatusOK, publicMinecraftClientJob(job))
}

func (s *Server) cancelMinecraftClientJob(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Minecraft launch cancellation requires an empty body")
		return
	}
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.client.job.cancel", Target: jobID, Result: "success"}
	state, err := s.repo.CancelMinecraftClientJob(r.Context(), session.Subject, workerID, jobID, event)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "minecraft_client_job_not_found", "Minecraft launch request was not found")
		return
	}
	if errors.Is(err, store.ErrWorkerJobConflict) {
		writeError(w, http.StatusConflict, "minecraft_client_job_conflict", "Minecraft launch request cannot be cancelled in its current state")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft launch request could not be cancelled")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"jobId": jobID, "state": state})
}

func (s *Server) claimMinecraftClientJob(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("workerID")
	if !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker claim body must be empty")
		return
	}
	worker, err := s.repo.GetWorkerForAuthentication(r.Context(), workerID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	now := time.Now().UTC()
	proof, err := auth.VerifyDeviceProof(worker.PublicKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
		r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, now)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	rawToken := make([]byte, 32)
	if _, err := rand.Read(rawToken); err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_client_job_unavailable", "Worker claim could not be completed")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(rawToken)
	job, claimed, err := s.repo.ClaimMinecraftClientJob(r.Context(), workerID, proof.RequestID, store.HashWorkerLeaseToken(token), now)
	if errors.Is(err, store.ErrWorkerAuthenticationUnavailable) || errors.Is(err, store.ErrWorkerProofReplay) || errors.Is(err, store.ErrWorkerProofLimit) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Worker claim could not be completed")
		return
	}
	if !claimed {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		JobID          string          `json:"jobId"`
		Type           string          `json:"type"`
		Attempt        int             `json:"attempt"`
		LeaseToken     string          `json:"leaseToken"`
		LeaseExpiresAt time.Time       `json:"leaseExpiresAt"`
		Input          json.RawMessage `json:"input"`
	}{job.ID, job.Type, job.Attempt, token, *job.LeaseExpiresAt, job.Input})
}

func (s *Server) completeMinecraftClientJob(w http.ResponseWriter, r *http.Request) {
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	if !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, store.MaxMinecraftClientJobResultBytes+1024)
	body, err := io.ReadAll(r.Body)
	if err != nil || !utf8.Valid(body) || manifest.ValidateJSON(body) != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker completion request is invalid")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var request struct {
		LeaseToken string          `json:"leaseToken"`
		Result     json.RawMessage `json:"result"`
	}
	if err := decoder.Decode(&request); err != nil || len(request.Result) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker completion request is invalid")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker completion request is invalid")
		return
	}
	tokenBytes, err := base64.RawURLEncoding.Strict().DecodeString(request.LeaseToken)
	if err != nil || len(tokenBytes) != 32 || base64.RawURLEncoding.EncodeToString(tokenBytes) != request.LeaseToken {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker completion request is invalid")
		return
	}
	worker, err := s.repo.GetWorkerForAuthentication(r.Context(), workerID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	now := time.Now().UTC()
	proof, err := auth.VerifyDeviceProof(worker.PublicKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
		r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, now)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	event := store.AuditEvent{RequestID: proof.RequestID, ActorSubject: worker.OwnerSubject, DeviceID: workerID,
		Action: "minecraft.client.job.complete", Target: jobID, Result: "success"}
	err = s.repo.CompleteMinecraftClientJob(r.Context(), workerID, jobID, proof.RequestID,
		store.HashWorkerLeaseToken(request.LeaseToken), request.Result, now, event)
	if errors.Is(err, store.ErrWorkerAuthenticationUnavailable) || errors.Is(err, store.ErrWorkerProofReplay) || errors.Is(err, store.ErrWorkerProofLimit) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	if errors.Is(err, store.ErrWorkerJobUnavailable) || errors.Is(err, store.ErrWorkerJobConflict) {
		writeError(w, http.StatusConflict, "minecraft_client_job_unavailable", "Minecraft launch request cannot be completed")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft launch result could not be stored")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) renewMinecraftClientJobLease(w http.ResponseWriter, r *http.Request) {
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	if !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) == 0 || !utf8.Valid(body) || manifest.ValidateJSON(body) != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker lease renewal request is invalid")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var request struct {
		LeaseToken string `json:"leaseToken"`
	}
	if err := decoder.Decode(&request); err != nil || request.LeaseToken == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker lease renewal request is invalid")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker lease renewal request is invalid")
		return
	}
	tokenBytes, err := base64.RawURLEncoding.Strict().DecodeString(request.LeaseToken)
	if err != nil || len(tokenBytes) != 32 || base64.RawURLEncoding.EncodeToString(tokenBytes) != request.LeaseToken {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker lease renewal request is invalid")
		return
	}
	worker, err := s.repo.GetWorkerForAuthentication(r.Context(), workerID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	now := time.Now().UTC()
	proof, err := auth.VerifyDeviceProof(worker.PublicKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
		r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, now)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	expiresAt, cancelRequested, err := s.repo.ExtendMinecraftClientJobLease(r.Context(), workerID, jobID, proof.RequestID,
		store.HashWorkerLeaseToken(request.LeaseToken), now)
	if errors.Is(err, store.ErrWorkerAuthenticationUnavailable) || errors.Is(err, store.ErrWorkerProofReplay) || errors.Is(err, store.ErrWorkerProofLimit) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	if errors.Is(err, store.ErrWorkerJobUnavailable) || errors.Is(err, store.ErrWorkerJobConflict) {
		writeError(w, http.StatusConflict, "minecraft_client_job_unavailable", "Minecraft client job lease cannot be renewed")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft client job lease could not be renewed")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		LeaseExpiresAt  time.Time `json:"leaseExpiresAt"`
		CancelRequested bool      `json:"cancelRequested"`
	}{expiresAt, cancelRequested})
}

func (s *Server) reportMinecraftClientJobProgress(w http.ResponseWriter, r *http.Request) {
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	if !deviceIDPattern.MatchString(workerID) || !validMinecraftClientJobPathID(jobID) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) == 0 || !utf8.Valid(body) || manifest.ValidateJSON(body) != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker progress request is invalid")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var request struct {
		LeaseToken string                            `json:"leaseToken"`
		Progress   *store.MinecraftClientJobProgress `json:"progress"`
	}
	if err := decoder.Decode(&request); err != nil || request.LeaseToken == "" || request.Progress == nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker progress request is invalid")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker progress request is invalid")
		return
	}
	tokenBytes, err := base64.RawURLEncoding.Strict().DecodeString(request.LeaseToken)
	if err != nil || len(tokenBytes) != 32 || base64.RawURLEncoding.EncodeToString(tokenBytes) != request.LeaseToken {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker progress request is invalid")
		return
	}
	worker, err := s.repo.GetWorkerForAuthentication(r.Context(), workerID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	now := time.Now().UTC()
	proof, err := auth.VerifyDeviceProof(worker.PublicKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
		r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, now)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	err = s.repo.UpdateMinecraftClientJobProgress(r.Context(), workerID, jobID, proof.RequestID,
		store.HashWorkerLeaseToken(request.LeaseToken), *request.Progress, now)
	if errors.Is(err, store.ErrWorkerAuthenticationUnavailable) || errors.Is(err, store.ErrWorkerProofReplay) || errors.Is(err, store.ErrWorkerProofLimit) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	if errors.Is(err, store.ErrWorkerJobProgressRateLimit) {
		writeError(w, http.StatusTooManyRequests, "minecraft_client_progress_rate_limit", "Worker progress updates are too frequent")
		return
	}
	if errors.Is(err, store.ErrWorkerJobUnavailable) || errors.Is(err, store.ErrWorkerJobConflict) {
		writeError(w, http.StatusConflict, "minecraft_client_job_unavailable", "Minecraft client job progress cannot be updated")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_client_job_unavailable", "Minecraft client progress could not be stored")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
