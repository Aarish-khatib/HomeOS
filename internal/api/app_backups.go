package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"homeos/internal/authz"
	"homeos/internal/store"
)

const maxAppBackupListPage = 100

type appBackupListResponse struct {
	Backups []store.AppBackup `json:"backups"`
}

func (s *Server) listAppBackups(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("appID")
	session, device, ok := s.authorizeRequest(w, r, appID, authz.Manage, false)
	if !ok {
		return
	}
	if _, err := s.repo.GetApp(r.Context(), appID); err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > maxAppBackupListPage {
			writeError(w, http.StatusBadRequest, "invalid_limit", "Backup list limit must be between 1 and 100")
			return
		}
		limit = parsed
	}
	backups, err := s.repo.ListAppBackups(r.Context(), appID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "backup_inventory_unavailable", "App backup inventory could not be loaded")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "app.backup.list", appID, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "App backup inventory could not be audited")
		return
	}
	if backups == nil {
		backups = []store.AppBackup{}
	}
	writeJSON(w, http.StatusOK, appBackupListResponse{Backups: backups})
}

func (s *Server) createAppBackup(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("appID")
	session, device, ok := s.authorizeRequest(w, r, appID, authz.Manage, true)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_backup_request", "App backup requests do not accept a body")
		return
	}
	if s.host == nil || s.jobs == nil {
		writeError(w, http.StatusServiceUnavailable, "backup_unavailable", "App backup creation is not available")
		return
	}
	app, err := s.repo.GetApp(r.Context(), appID)
	if err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	if app.State != "stopped" {
		writeError(w, http.StatusConflict, "app_must_be_stopped", "The app must be stopped before a backup can be queued")
		return
	}
	requestKey, ok := idempotencyKey(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	jobID, err := newAppBackupJobID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "backup_request_unavailable", "App backup request could not be created")
		return
	}
	job, _, err := s.repo.CreateAppBackupJob(r.Context(), store.Job{ID: jobID, AppID: appID, RequestKey: requestKey,
		Operation: "backup", State: "queued", RequestedBy: session.Subject}, store.AuditEvent{RequestID: jobID,
		ActorSubject: session.Subject, DeviceID: device.ID, Action: "app.backup.request", Target: appID, Result: "success"})
	if err != nil {
		writeError(w, http.StatusConflict, "backup_request_rejected", "App backup request conflicts with current app operations")
		return
	}
	// The durable queue is authoritative. The engine's requeue loop will pick
	// up this request if its bounded in-memory channel is temporarily full.
	if job.State == "queued" {
		_ = s.jobs.Enqueue(context.WithoutCancel(r.Context()), job.ID)
	}
	w.Header().Set("Location", "/api/v1/jobs/"+job.ID)
	writeJSON(w, http.StatusAccepted, job)
}

func newAppBackupJobID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", errors.New("generate app backup job ID")
	}
	return hex.EncodeToString(value[:]), nil
}

func appBackupJobIDValid(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
