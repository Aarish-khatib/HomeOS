package api

import (
	"database/sql"
	"homeos/internal/store"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

var notificationIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

func (s *Server) listNotifications(w http.ResponseWriter, r *http.Request) {
	session, _, ok := s.authenticate(w, r, false)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "Notification limit must be between 1 and 100")
			return
		}
		limit = parsed
	}
	var before string
	if raw := r.URL.Query().Get("before"); raw != "" {
		if len(raw) != 32 || !notificationIDPattern.MatchString(raw) {
			writeError(w, http.StatusBadRequest, "invalid_cursor", "Notification cursor must be a 32-character hexadecimal ID")
			return
		}
		before = raw
	}
	items, err := s.repo.ListNotifications(r.Context(), session.Subject, before, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "notifications_unavailable", "Notifications could not be loaded")
		return
	}
	response := struct {
		Notifications []store.Notification `json:"notifications"`
		NextBefore    string               `json:"nextBefore,omitempty"`
	}{Notifications: items}
	if len(items) == limit && len(items) > 0 {
		response.NextBefore = items[len(items)-1].ID
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) markNotificationRead(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authenticate(w, r, true)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	id := r.PathValue("notificationID")
	if len(id) != 32 || !notificationIDPattern.MatchString(id) {
		writeError(w, http.StatusNotFound, "notification_not_found", "Notification was not found")
		return
	}
	if err := s.repo.MarkNotificationRead(r.Context(), session.Subject, id, time.Now().UTC()); err != nil {
		if err == sql.ErrNoRows {
			writeError(w, http.StatusNotFound, "notification_not_found", "Notification was not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "notification_unavailable", "Notification could not be updated")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "notification.read", "inbox", "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The notification update could not be recorded")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}{ID: id, State: "read"})
}
