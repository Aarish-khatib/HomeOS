package api

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"
	"unicode/utf8"

	"homeos/internal/store"
	"homeos/internal/workerjob"
)

type ownerWorkerPoolJobResponse struct {
	JobID             string                 `json:"jobId"`
	RoutingMode       string                 `json:"routingMode"`
	EligibleWorkerIDs []string               `json:"eligibleWorkerIds"`
	AssignedWorkerID  string                 `json:"assignedWorkerId,omitempty"`
	Type              string                 `json:"type"`
	State             string                 `json:"state"`
	Attempt           int                    `json:"attempt"`
	LeaseExpiresAt    *time.Time             `json:"leaseExpiresAt,omitempty"`
	Result            *store.WorkerJobResult `json:"result,omitempty"`
	CreatedAt         time.Time              `json:"createdAt"`
	UpdatedAt         time.Time              `json:"updatedAt"`
}

func publicWorkerPoolJob(job store.WorkerJob) ownerWorkerPoolJobResponse {
	return ownerWorkerPoolJobResponse{
		JobID: job.ID, RoutingMode: job.RoutingMode, EligibleWorkerIDs: append([]string(nil), job.CandidateIDs...),
		AssignedWorkerID: job.WorkerID, Type: job.Type, State: job.State, Attempt: job.Attempt,
		LeaseExpiresAt: job.LeaseExpiresAt, Result: job.Result, CreatedAt: job.CreatedAt, UpdatedAt: job.UpdatedAt,
	}
}

func (s *Server) createWorkerPoolJob(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, workerJobWireLimit)
	session, device, ok := s.authorizeWorkerOwner(w, r, true)
	if !ok {
		return
	}
	rawBody, err := readBody(r)
	if err != nil || !utf8.Valid(rawBody) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker pool job JSON must be valid UTF-8")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(rawBody))
	var input struct {
		Type              string   `json:"type"`
		Text              string   `json:"text"`
		EligibleWorkerIDs []string `json:"eligibleWorkerIds"`
	}
	if decodeJSONBody(w, r, &input) != nil || workerjob.ValidateInput(input.Type, input.Text) != nil ||
		!validWorkerPoolCandidateIDs(input.EligibleWorkerIDs) {
		writeError(w, http.StatusBadRequest, "invalid_request", "A fixed worker job and 2 to 64 unique eligible workers are required")
		return
	}
	var rawID [16]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "worker_job_unavailable", "Worker pool job could not be created")
		return
	}
	jobID := hex.EncodeToString(rawID[:])
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "worker.job.pool.create", Target: jobID, Result: "success"}
	job, err := s.repo.CreateWorkerPoolJob(r.Context(), store.WorkerJob{ID: jobID, OwnerSubject: session.Subject,
		RoutingMode: "pool", Type: input.Type, InputText: input.Text}, input.EligibleWorkerIDs, event)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "worker_pool_candidate_unavailable", "One or more selected workers are not available")
		return
	}
	if errors.Is(err, store.ErrWorkerJobIncompatible) {
		writeError(w, http.StatusConflict, "worker_job_incompatible", "One or more selected workers do not support this fixed job type")
		return
	}
	if errors.Is(err, store.ErrWorkerJobCapacity) {
		writeError(w, http.StatusTooManyRequests, "worker_job_capacity", "Worker job capacity is full; completed history was preserved")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "worker_job_unavailable", "Worker pool job could not be created")
		return
	}
	writeJSON(w, http.StatusAccepted, publicWorkerPoolJob(job))
}

func (s *Server) getWorkerPoolJob(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeWorkerOwner(w, r, false)
	if !ok {
		return
	}
	jobID := r.PathValue("jobID")
	job, err := s.repo.GetWorkerPoolJob(r.Context(), session.Subject, jobID, time.Now().UTC())
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "worker_job_not_found", "Worker pool job was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "worker_job_unavailable", "Worker pool job could not be loaded")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "worker.job.pool.read", jobID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Worker pool job access could not be audited")
		return
	}
	writeJSON(w, http.StatusOK, publicWorkerPoolJob(job))
}

func (s *Server) cancelWorkerPoolJob(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	session, device, ok := s.authorizeWorkerOwner(w, r, true)
	if !ok {
		return
	}
	body, err := readBody(r)
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker pool job cancellation requires an empty body")
		return
	}
	jobID := r.PathValue("jobID")
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "worker.job.pool.cancel", Target: jobID, Result: "success"}
	err = s.repo.CancelWorkerPoolJob(r.Context(), session.Subject, jobID, event)
	if errors.Is(err, store.ErrWorkerJobUnavailable) {
		writeError(w, http.StatusNotFound, "worker_job_not_found", "Worker pool job was not found")
		return
	}
	if errors.Is(err, store.ErrWorkerJobConflict) {
		writeError(w, http.StatusConflict, "worker_job_conflict", "Worker pool job is already in a terminal state")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "worker_job_unavailable", "Worker pool job could not be cancelled")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"jobId": jobID, "state": "cancelled"})
}

func validWorkerPoolCandidateIDs(candidateIDs []string) bool {
	if len(candidateIDs) < 2 || len(candidateIDs) > store.MaxWorkerPoolCandidates {
		return false
	}
	seen := make(map[string]struct{}, len(candidateIDs))
	for _, candidateID := range candidateIDs {
		if !deviceIDPattern.MatchString(candidateID) {
			return false
		}
		if _, exists := seen[candidateID]; exists {
			return false
		}
		seen[candidateID] = struct{}{}
	}
	return true
}
