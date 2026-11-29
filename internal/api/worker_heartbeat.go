package api

import (
	"errors"
	"io"
	"net/http"
	"time"

	"homeos/internal/auth"
	"homeos/internal/store"
)

func (s *Server) workerHeartbeat(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("workerID")
	if !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker heartbeat body must be empty")
		return
	}
	worker, err := s.repo.GetWorkerForAuthentication(r.Context(), workerID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	proof, err := auth.VerifyDeviceProof(worker.PublicKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
		r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, time.Now())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
		return
	}
	if err := s.repo.RecordWorkerHeartbeat(r.Context(), workerID, proof.RequestID, time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrWorkerAuthenticationUnavailable) || errors.Is(err, store.ErrWorkerProofReplay) || errors.Is(err, store.ErrWorkerProofLimit) {
			writeError(w, http.StatusUnauthorized, "worker_authentication_failed", "Worker authentication failed")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "worker_heartbeat_unavailable", "Worker heartbeat could not be recorded")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
