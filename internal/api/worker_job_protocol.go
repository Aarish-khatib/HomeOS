package api

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"homeos/internal/auth"
	"homeos/internal/manifest"
	"homeos/internal/store"
	"homeos/internal/workerjob"
)

const workerJobWireLimit = 200 << 10
const workerJobCompletionWireLimit = store.MaxWorkerJobResultSize + 1024

type ownerWorkerJobResponse struct {
	JobID          string                 `json:"jobId"`
	WorkerID       string                 `json:"workerId"`
	Type           string                 `json:"type"`
	State          string                 `json:"state"`
	Attempt        int                    `json:"attempt"`
	LeaseExpiresAt *time.Time             `json:"leaseExpiresAt,omitempty"`
	Result         *store.WorkerJobResult `json:"result,omitempty"`
	CreatedAt      time.Time              `json:"createdAt"`
	UpdatedAt      time.Time              `json:"updatedAt"`
}

func publicWorkerJob(job store.WorkerJob) ownerWorkerJobResponse {
	return ownerWorkerJobResponse{JobID: job.ID, WorkerID: job.WorkerID, Type: job.Type, State: job.State,
		Attempt: job.Attempt, LeaseExpiresAt: job.LeaseExpiresAt, Result: job.Result, CreatedAt: job.CreatedAt, UpdatedAt: job.UpdatedAt}
}

func (s *Server) createWorkerJob(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("workerID")
	r.Body = http.MaxBytesReader(w, r.Body, workerJobWireLimit)
	session, device, ok := s.authorizeWorkerOwner(w, r, true)
	if !ok {
		return
	}
	rawBody, err := readBody(r)
	if err != nil || !utf8.Valid(rawBody) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker job JSON must be valid UTF-8")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(rawBody))
	var input struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if !deviceIDPattern.MatchString(workerID) || decodeJSONBody(w, r, &input) != nil || workerjob.ValidateInput(input.Type, input.Text) != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "A valid fixed worker job with at most 32 KiB of UTF-8 text is required")
		return
	}
	rawID := make([]byte, 24)
	if _, err := rand.Read(rawID); err != nil {
		writeError(w, http.StatusInternalServerError, "job_unavailable", "A worker job could not be created")
		return
	}
	jobID := base64.RawURLEncoding.EncodeToString(rawID)
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "worker.job.create", Target: jobID, Result: "success"}
	job, err := s.repo.CreateWorkerJob(r.Context(), store.WorkerJob{ID: jobID, OwnerSubject: session.Subject,
		WorkerID: workerID, Type: input.Type, InputText: input.Text}, event)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "worker_not_found", "Worker was not found or is unavailable")
		return
	}
	if errors.Is(err, store.ErrWorkerJobCapacity) {
		writeError(w, http.StatusTooManyRequests, "worker_job_capacity", "Worker job capacity is full; completed history was preserved")
		return
	}
	if errors.Is(err, store.ErrWorkerJobIncompatible) {
		writeError(w, http.StatusConflict, "worker_job_incompatible", "Selected worker does not advertise the compatibility label required by this fixed job type")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "worker_job_unavailable", "Worker job could not be created")
		return
	}
	writeJSON(w, http.StatusAccepted, publicWorkerJob(job))
}

func (s *Server) getWorkerJob(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeWorkerOwner(w, r, false)
	if !ok {
		return
	}
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	job, err := s.repo.GetWorkerJob(r.Context(), session.Subject, workerID, jobID, time.Now().UTC())
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "worker_job_not_found", "Worker job was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "worker_job_unavailable", "Worker job could not be loaded")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "worker.job.read", jobID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Worker job access could not be audited")
		return
	}
	writeJSON(w, http.StatusOK, publicWorkerJob(job))
}

func (s *Server) cancelWorkerJob(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	session, device, ok := s.authorizeWorkerOwner(w, r, true)
	if !ok {
		return
	}
	body, err := readBody(r)
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker job cancellation requires an empty body")
		return
	}
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "worker.job.cancel", Target: jobID, Result: "success"}
	err = s.repo.CancelWorkerJob(r.Context(), session.Subject, workerID, jobID, event)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "worker_job_not_found", "Worker job was not found")
		return
	}
	if errors.Is(err, store.ErrWorkerJobConflict) {
		writeError(w, http.StatusConflict, "worker_job_conflict", "Worker job is already in a terminal state")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "worker_job_unavailable", "Worker job could not be cancelled")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"jobId": jobID, "state": "cancelled"})
}

func (s *Server) claimWorkerJob(w http.ResponseWriter, r *http.Request) {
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
		writeError(w, http.StatusInternalServerError, "worker_job_unavailable", "Worker claim could not be completed")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(rawToken)
	job, claimed, err := s.repo.ClaimWorkerJob(r.Context(), workerID, proof.RequestID, store.HashWorkerLeaseToken(token), now)
	if errors.Is(err, store.ErrWorkerAuthenticationUnavailable) || errors.Is(err, store.ErrWorkerProofReplay) || errors.Is(err, store.ErrWorkerProofLimit) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "worker_job_unavailable", "Worker claim could not be completed")
		return
	}
	if !claimed {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	job.LeaseToken = token
	job.LeaseTokenHash = ""
	writeJSON(w, http.StatusOK, struct {
		JobID          string    `json:"jobId"`
		Type           string    `json:"type"`
		Text           string    `json:"text"`
		Attempt        int       `json:"attempt"`
		LeaseToken     string    `json:"leaseToken"`
		LeaseExpiresAt time.Time `json:"leaseExpiresAt"`
	}{JobID: job.ID, Type: job.Type, Text: job.InputText, Attempt: job.Attempt, LeaseToken: job.LeaseToken, LeaseExpiresAt: *job.LeaseExpiresAt})
}

func (s *Server) completeWorkerJob(w http.ResponseWriter, r *http.Request) {
	workerID, jobID := r.PathValue("workerID"), r.PathValue("jobID")
	if !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, workerJobCompletionWireLimit)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker completion request is invalid")
		return
	}
	if err := manifest.ValidateJSON(body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker completion request is invalid")
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var input struct {
		LeaseToken string                `json:"leaseToken"`
		Result     store.WorkerJobResult `json:"result"`
	}
	if err := decoder.Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker completion request is invalid")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker completion request is invalid")
		return
	}
	tokenBytes, err := base64.RawURLEncoding.Strict().DecodeString(input.LeaseToken)
	if err != nil || len(tokenBytes) != 32 || base64.RawURLEncoding.EncodeToString(tokenBytes) != input.LeaseToken {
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
	err = s.repo.CompleteWorkerJob(r.Context(), workerID, jobID, proof.RequestID, store.HashWorkerLeaseToken(input.LeaseToken), input.Result, now)
	if errors.Is(err, store.ErrWorkerAuthenticationUnavailable) || errors.Is(err, store.ErrWorkerProofReplay) || errors.Is(err, store.ErrWorkerProofLimit) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	if errors.Is(err, store.ErrWorkerJobUnavailable) || errors.Is(err, store.ErrWorkerJobConflict) {
		writeError(w, http.StatusConflict, "worker_job_unavailable", "Worker job cannot be completed")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "worker_job_unavailable", "Worker job completion could not be stored")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
