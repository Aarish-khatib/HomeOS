package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/store"
)

const (
	workerPairingTTL = 10 * time.Minute
	maxWorkerBody    = 16 << 10
)

var workerCapabilityPattern = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,31}$`)

type workerPublicRecord struct {
	ID           string     `json:"workerId"`
	Label        string     `json:"label"`
	Platform     string     `json:"platform"`
	Capabilities []string   `json:"declaredCapabilities"`
	State        string     `json:"state"`
	PairedAt     time.Time  `json:"pairedAt"`
	LastSeenAt   *time.Time `json:"lastSeenAt,omitempty"`
}

func publicWorker(worker store.Worker) workerPublicRecord {
	capabilities := append([]string(nil), worker.Capabilities...)
	return workerPublicRecord{ID: worker.ID, Label: worker.Label, Platform: worker.Platform,
		Capabilities: capabilities, State: worker.State, PairedAt: worker.PairedAt, LastSeenAt: worker.LastSeenAt}
}

func (s *Server) createWorkerPairing(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeWorkerOwner(w, r, true)
	if !ok {
		return
	}
	var input struct {
		WorkerID string `json:"workerId"`
	}
	if err := decodeJSONBody(w, r, &input); err != nil || !deviceIDPattern.MatchString(input.WorkerID) {
		writeError(w, http.StatusBadRequest, "invalid_request", "A valid worker ID is required")
		return
	}
	body, err := readBody(r)
	if err != nil || len(body) > maxWorkerBody {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Worker pairing request exceeds its size limit")
		return
	}
	rawCode := make([]byte, 32)
	if _, err := rand.Read(rawCode); err != nil {
		writeError(w, http.StatusInternalServerError, "pairing_unavailable", "A worker pairing code could not be created")
		return
	}
	code := base64.RawURLEncoding.EncodeToString(rawCode)
	digest := sha256.Sum256([]byte(code))
	expiresAt := time.Now().UTC().Add(workerPairingTTL)
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "worker.pairing.issue", Target: input.WorkerID, Result: "success"}
	if err := s.repo.CreateWorkerPairing(r.Context(), session.Subject, input.WorkerID, hex.EncodeToString(digest[:]), expiresAt, event); err != nil {
		if errors.Is(err, store.ErrWorkerExists) {
			writeError(w, http.StatusConflict, "worker_exists", "This worker ID is already enrolled")
			return
		}
		if errors.Is(err, store.ErrWorkerLimitReached) {
			writeError(w, http.StatusConflict, "worker_limit_reached", "The household worker inventory has reached its limit")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "pairing_unavailable", "A worker pairing code could not be stored")
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		WorkerID    string    `json:"workerId"`
		PairingCode string    `json:"pairingCode"`
		ExpiresAt   time.Time `json:"expiresAt"`
	}{WorkerID: input.WorkerID, PairingCode: code, ExpiresAt: expiresAt})
}

func (s *Server) redeemWorkerPairing(w http.ResponseWriter, r *http.Request) {
	var input struct {
		WorkerID     string   `json:"workerId"`
		PairingCode  string   `json:"pairingCode"`
		Label        string   `json:"label"`
		Platform     string   `json:"platform"`
		Capabilities []string `json:"declaredCapabilities"`
		PublicKey    string   `json:"publicKey"`
	}
	if err := decodeJSONBody(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker pairing request is invalid")
		return
	}
	body, err := readBody(r)
	if err != nil || len(body) == 0 || len(body) > maxWorkerBody {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Worker pairing request exceeds its size limit")
		return
	}
	if !deviceIDPattern.MatchString(input.WorkerID) || !validWorkerLabel(input.Label) ||
		!validWorkerPlatform(input.Platform) || !validWorkerCapabilities(input.Capabilities) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker pairing request is invalid")
		return
	}
	codeBytes, err := base64.RawURLEncoding.Strict().DecodeString(input.PairingCode)
	if err != nil || len(codeBytes) != 32 || base64.RawURLEncoding.EncodeToString(codeBytes) != input.PairingCode {
		writeError(w, http.StatusForbidden, "pairing_unavailable", "Worker pairing code is invalid or expired")
		return
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(input.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(publicKey) != input.PublicKey {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker pairing request is invalid")
		return
	}
	proof, err := auth.VerifyDeviceProof(input.PublicKey, r.Method, r.URL.RequestURI(), r.Header.Get("X-HomeOS-Request-ID"),
		r.Header.Get("X-HomeOS-Timestamp"), r.Header.Get("X-HomeOS-Device-Signature"), body, time.Now())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "device_proof_invalid", "Worker key proof could not be verified")
		return
	}
	digest := sha256.Sum256([]byte(input.PairingCode))
	capabilities := append([]string(nil), input.Capabilities...)
	sort.Strings(capabilities)
	worker := store.Worker{ID: input.WorkerID, Label: strings.TrimSpace(input.Label), Platform: input.Platform,
		Capabilities: capabilities, PublicKey: input.PublicKey}
	event := store.AuditEvent{RequestID: proof.RequestID, DeviceID: input.WorkerID, Action: "worker.pairing.redeem", Target: input.WorkerID, Result: "success"}
	registered, err := s.repo.RedeemWorkerPairing(r.Context(), hex.EncodeToString(digest[:]), worker, event)
	if err != nil {
		if errors.Is(err, store.ErrWorkerPairingUnavailable) {
			writeError(w, http.StatusForbidden, "pairing_unavailable", "Worker pairing code is invalid or expired")
			return
		}
		if errors.Is(err, store.ErrWorkerExists) {
			writeError(w, http.StatusConflict, "worker_exists", "This worker ID is already enrolled")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "pairing_unavailable", "Worker pairing could not be completed")
		return
	}
	writeJSON(w, http.StatusCreated, publicWorker(registered))
}

func (s *Server) listWorkers(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeWorkerOwner(w, r, false)
	if !ok {
		return
	}
	workers, err := s.repo.ListWorkers(r.Context(), session.Subject)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "worker.list", "workers", "failure")
		writeError(w, http.StatusServiceUnavailable, "worker_inventory_unavailable", "Worker inventory could not be loaded")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "worker.list", "workers", "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Worker inventory could not be audited")
		return
	}
	response := make([]workerPublicRecord, 0, len(workers))
	for _, worker := range workers {
		response = append(response, publicWorker(worker))
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) changeWorkerState(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeWorkerOwner(w, r, true)
	if !ok {
		return
	}
	workerID := r.PathValue("workerID")
	if !deviceIDPattern.MatchString(workerID) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker ID is invalid")
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Worker state request exceeds its size limit")
		return
	}
	if len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "Worker state requests must have an empty body")
		return
	}
	var state string
	switch r.PathValue("action") {
	case "pause":
		state = "paused"
	case "resume":
		state = "active"
	case "revoke":
		state = "revoked"
	default:
		writeError(w, http.StatusNotFound, "route_not_found", "Route was not found")
		return
	}
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "worker." + r.PathValue("action"), Target: workerID, Result: "success"}
	worker, err := s.repo.SetWorkerState(r.Context(), session.Subject, workerID, state, event)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrWorkerPairingUnavailable) {
			writeError(w, http.StatusNotFound, "worker_not_found", "Worker was not found")
			return
		}
		if errors.Is(err, store.ErrWorkerStateConflict) {
			writeError(w, http.StatusConflict, "worker_state_conflict", "Worker state cannot make that transition")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "worker_state_unavailable", "Worker state could not be changed")
		return
	}
	writeJSON(w, http.StatusOK, publicWorker(worker))
}

func (s *Server) authorizeWorkerOwner(w http.ResponseWriter, r *http.Request, mutating bool) (auth.Session, store.Device, bool) {
	session, device, ok := s.authorizeRequest(w, r, "", authz.Admin, mutating)
	if !ok {
		return auth.Session{}, store.Device{}, false
	}
	role, err := s.access.Authorize(r.Context(), session.Subject, device.ID, "", authz.Admin)
	if err != nil {
		writeError(w, http.StatusForbidden, "access_denied", "Access was denied")
		return auth.Session{}, store.Device{}, false
	}
	if role != "owner" {
		if auditErr := s.recordAPIAction(r.Context(), r, session, device, "worker.access.denied", "workers", "denied"); auditErr != nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Worker access decision could not be audited")
			return auth.Session{}, store.Device{}, false
		}
		writeError(w, http.StatusForbidden, "owner_required", "Only the household owner can manage workers")
		return auth.Session{}, store.Device{}, false
	}
	return session, device, true
}

func validWorkerLabel(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 128 {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validWorkerPlatform(value string) bool {
	switch value {
	case "linux", "windows", "macos", "android":
		return true
	default:
		return false
	}
}

func validWorkerCapabilities(values []string) bool {
	if len(values) == 0 || len(values) > 16 {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !workerCapabilityPattern.MatchString(value) {
			return false
		}
		if _, exists := seen[value]; exists {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}
