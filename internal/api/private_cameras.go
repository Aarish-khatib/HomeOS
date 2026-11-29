package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"homeos/internal/authz"
	"homeos/internal/camera/frigate"
)

func (s *Server) getPrivateCameraStatus(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "private-cameras", authz.Read, false)
	if !ok {
		return
	}
	if s.privateCameras == nil {
		writeError(w, http.StatusServiceUnavailable, "private_cameras_unavailable", "Private camera service is not configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()
	snapshot, err := s.privateCameras.Snapshot(ctx)
	result := "success"
	if err != nil {
		result = "failure"
	}
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "private_cameras.list", "frigate", result); auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Private camera access could not be recorded")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "private_cameras_failed", "Private camera status could not be read")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, snapshot)
}

func (s *Server) getPrivateBirdseye(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "private-cameras", authz.Read, false)
	if !ok {
		return
	}
	if s.privateCameras == nil {
		writeError(w, http.StatusServiceUnavailable, "private_cameras_unavailable", "Private camera service is not configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()
	image, err := s.privateCameras.BirdseyeJPEG(ctx, 720)
	result := "success"
	if err != nil {
		result = "failure"
	}
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "private_cameras.birdseye.read", "frigate-birdseye", result); auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Private camera access could not be recorded")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "private_birdseye_failed", "Birdseye snapshot could not be read")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(image)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(image)
}

func (s *Server) getPrivateCameraEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeRequest(w, r, "private-cameras", authz.Read, false)
	if !ok {
		return
	}
	if s.privateCameras == nil {
		writeError(w, http.StatusServiceUnavailable, "private_cameras_unavailable", "Private camera service is not configured")
		return
	}
	camera, limit, valid := parsePrivateCameraEventQuery(r.URL.RawQuery)
	if !valid {
		writeError(w, http.StatusBadRequest, "invalid_query", "Camera event query is invalid")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()
	events, err := s.privateCameras.RecentEvents(ctx, camera, limit)
	result := "success"
	if err != nil {
		result = "failure"
	}
	target := "frigate-events"
	if camera != "" {
		target = "frigate-events:" + camera
	}
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "private_cameras.events.read", target, result); auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Private camera access could not be recorded")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "private_camera_events_failed", "Camera events could not be read")
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func parsePrivateCameraEventQuery(raw string) (camera string, limit int, valid bool) {
	limit = 20
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", 0, false
	}
	for key, entries := range values {
		if len(entries) != 1 {
			return "", 0, false
		}
		switch key {
		case "camera":
			camera = entries[0]
			if !validPrivateCameraName(camera) {
				return "", 0, false
			}
		case "limit":
			if entries[0] == "" || strings.TrimSpace(entries[0]) != entries[0] {
				return "", 0, false
			}
			parsed, parseErr := strconv.Atoi(entries[0])
			if parseErr != nil || parsed < 1 || parsed > 50 {
				return "", 0, false
			}
			limit = parsed
		default:
			return "", 0, false
		}
	}
	return camera, limit, true
}

func validPrivateCameraName(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

var _ interface {
	Snapshot(context.Context) (frigate.Snapshot, error)
	BirdseyeJPEG(context.Context, int) ([]byte, error)
	RecentEvents(context.Context, string, int) (frigate.EventSnapshot, error)
} = (*frigate.Client)(nil)
