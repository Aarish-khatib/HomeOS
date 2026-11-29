package api

import (
	"errors"
	"net/http"
	"time"

	"homeos/internal/authz"
	"homeos/internal/store"
)

type createDataRetentionPreviewRequest struct {
	Classes []store.DataRetentionClass `json:"classes"`
}

type applyDataRetentionPreviewRequest struct {
	Confirmation string `json:"confirmation"`
}

func (s *Server) createDataRetentionPreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input createDataRetentionPreviewRequest
	if err := decodeJSONBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_data_retention_selection", "Choose one or more supported expired-data classes")
		return
	}
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "data.retention.preview", Target: "data-retention-preview", Result: "success"}
	preview, err := s.repo.CreateDataRetentionPreview(r.Context(), session.Subject, device.ID, requestKey, input.Classes, time.Now().UTC(), event)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrDataRetentionInvalid):
			writeError(w, http.StatusBadRequest, "invalid_data_retention_selection", "Choose one or more supported expired-data classes")
		case errors.Is(err, store.ErrDataRetentionConflict):
			writeError(w, http.StatusConflict, "idempotency_key_conflict", "This idempotency key was already used for a different request")
		case errors.Is(err, store.ErrDataRetentionCapacity):
			writeError(w, http.StatusTooManyRequests, "data_retention_preview_capacity", "Too many recent previews exist; retry after older previews expire")
		default:
			writeError(w, http.StatusInternalServerError, "data_retention_unavailable", "Expired data could not be previewed")
		}
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *Server) applyDataRetentionPreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input applyDataRetentionPreviewRequest
	if err := decodeJSONBody(w, r, &input); err != nil || len(input.Confirmation) > 64 {
		writeError(w, http.StatusBadRequest, "invalid_data_retention_confirmation", "Confirm the exact phrase shown by the preview")
		return
	}
	previewID := r.PathValue("previewID")
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "data.retention.apply", Target: previewID, Result: "success"}
	result, err := s.repo.ApplyDataRetentionPreview(r.Context(), session.Subject, device.ID, requestKey, previewID,
		input.Confirmation, time.Now().UTC(), event)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrDataRetentionInvalid):
			writeError(w, http.StatusBadRequest, "invalid_data_retention_confirmation", "Confirm the exact phrase shown by the preview")
		case errors.Is(err, store.ErrDataRetentionConflict):
			writeError(w, http.StatusConflict, "idempotency_key_conflict", "This idempotency key was already used for a different request")
		case errors.Is(err, store.ErrDataRetentionNotFound), errors.Is(err, store.ErrDataRetentionForbidden):
			writeError(w, http.StatusNotFound, "data_retention_preview_not_found", "The preview is unavailable")
		case errors.Is(err, store.ErrDataRetentionExpired):
			writeError(w, http.StatusConflict, "data_retention_preview_expired", "Create a new preview before applying retention")
		case errors.Is(err, store.ErrDataRetentionUsed):
			writeError(w, http.StatusConflict, "data_retention_preview_used", "This preview has already been used")
		case errors.Is(err, store.ErrDataRetentionStale):
			writeError(w, http.StatusConflict, "data_retention_preview_stale", "The eligible record counts changed; create a new preview")
		default:
			writeError(w, http.StatusInternalServerError, "data_retention_unavailable", "Expired data could not be applied")
		}
		return
	}
	writeJSON(w, http.StatusOK, result)
}
