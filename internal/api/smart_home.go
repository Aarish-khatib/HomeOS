package api

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"time"

	"homeos/internal/authz"
)

type homeAssistantController interface {
	AllowedControlEntityIDs() []string
	ControlEntity(context.Context, string, string) error
}

var smartHomeEntityIDPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}\.[a-z0-9_]{1,64}$`)

func (s *Server) listSmartHomeEntities(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "smart-home", authz.Read, false)
	if !ok {
		return
	}
	if s.homeAssistant == nil {
		writeError(w, http.StatusServiceUnavailable, "smart_home_unavailable", "Home Assistant is not configured")
		return
	}
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "smart_home.entities.list", "home-assistant", "success"); auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Smart-home access could not be recorded")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]any{"entityIds": s.homeAssistant.AllowedEntityIDs()})
}

func (s *Server) getSmartHomeEntity(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "smart-home", authz.Read, false)
	if !ok {
		return
	}
	if s.homeAssistant == nil {
		writeError(w, http.StatusServiceUnavailable, "smart_home_unavailable", "Home Assistant is not configured")
		return
	}
	entityID := r.PathValue("entityID")
	if !smartHomeEntityIDPattern.MatchString(entityID) {
		writeError(w, http.StatusBadRequest, "invalid_entity_id", "The entity ID is invalid")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	state, err := s.homeAssistant.ReadState(ctx, entityID)
	result := "success"
	if err != nil {
		result = "failure"
	}
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "smart_home.entity.read", entityID, result); auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Smart-home access could not be recorded")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "smart_home_read_failed", "The configured Home Assistant entity could not be read")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) controlSmartHomeEntity(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "smart-home", authz.Operate, true)
	if !ok {
		return
	}
	controller, ok := s.homeAssistant.(homeAssistantController)
	if !ok || len(controller.AllowedControlEntityIDs()) == 0 {
		writeError(w, http.StatusServiceUnavailable, "smart_home_control_unavailable", "Smart-home controls are not configured")
		return
	}
	entityID := r.PathValue("entityID")
	if !smartHomeEntityIDPattern.MatchString(entityID) {
		writeError(w, http.StatusBadRequest, "invalid_entity_id", "The entity ID is invalid")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		Service string `json:"service"`
	}
	if decodeJSONBody(w, r, &input) != nil || (input.Service != "turn_on" && input.Service != "turn_off") {
		writeError(w, http.StatusBadRequest, "invalid_smart_home_action", "Only turn_on and turn_off are supported")
		return
	}
	target := entityID + ":" + input.Service
	if !slices.Contains(controller.AllowedControlEntityIDs(), entityID) {
		if err := s.recordAPIAction(r.Context(), r, session, device, "smart_home.entity.control.request", target, "failure"); err != nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Smart-home access could not be recorded")
			return
		}
		writeError(w, http.StatusForbidden, "smart_home_entity_denied", "The entity is not configured for control")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "smart_home.entity.control.request", target, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Smart-home access could not be recorded")
		return
	}
	if _, _, ok := s.authorizeAuthenticatedRequest(w, r, "smart-home", authz.Operate, session, device, true); !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	controlErr := controller.ControlEntity(ctx, entityID, input.Service)
	outcome := "success"
	if controlErr != nil {
		outcome = "failure"
	}
	auditErr := s.recordAPIAction(r.Context(), r, session, device, "smart_home.entity.control", target, outcome)
	if auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The action result could not be fully recorded; inspect the entity state before retrying")
		return
	}
	if controlErr != nil {
		writeError(w, http.StatusBadGateway, "smart_home_control_failed", "Home Assistant did not confirm the requested action; inspect the entity state before retrying")
		return
	}
	verification := s.verifySmartHomeActionState(r.Context(), session.Subject, device.ID, entityID, input.Service)
	verificationResult := "failure"
	if verification == "confirmed" {
		verificationResult = "success"
	}
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "smart_home.entity.control.verify", target, verificationResult); auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The action may have been accepted but its state check could not be recorded; inspect the entity before retrying")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]string{"entityId": entityID, "service": input.Service, "state": "accepted", "verification": verification})
}
