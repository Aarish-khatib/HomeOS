package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

const maxMinecraftRunnerPairingBody = 16 << 10

var minecraftRunnerAPIID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

type minecraftRunnerRepository interface {
	IssueMinecraftRunnerPairing(context.Context, string, string, string, time.Time, time.Time, store.AuditEvent) (store.MinecraftRunnerPairing, error)
	BindMinecraftRunnerPairingChallenge(context.Context, string, store.MinecraftRunnerRegistration, minecraftremote.AgeRecipientChallenge, time.Time, store.AuditEvent) error
	RedeemMinecraftRunnerPairing(context.Context, string, store.MinecraftRunnerRegistration, minecraftremote.AgeRecipientProof, time.Time, store.AuditEvent) (store.MinecraftRunner, error)
	ListMinecraftRunners(context.Context, string) ([]store.MinecraftRunnerListItem, error)
	SetMinecraftRunnerState(context.Context, string, string, string, time.Time, store.AuditEvent) (store.MinecraftRunner, error)
}

type minecraftRunnerPairingRequest struct {
	RunnerID string `json:"runnerId"`
}

type minecraftRunnerCandidateRequest struct {
	RunnerID            string                              `json:"runnerId"`
	PairingCode         string                              `json:"pairingCode"`
	PublicKey           string                              `json:"publicKey"`
	AgeBinding          minecraftremote.AgeRecipientBinding `json:"ageBinding"`
	AgeBindingSignature string                              `json:"ageBindingSignature"`
}

type minecraftRunnerRedeemRequest struct {
	RunnerID            string                              `json:"runnerId"`
	PairingCode         string                              `json:"pairingCode"`
	PublicKey           string                              `json:"publicKey"`
	AgeBinding          minecraftremote.AgeRecipientBinding `json:"ageBinding"`
	AgeBindingSignature string                              `json:"ageBindingSignature"`
	Proof               minecraftremote.AgeRecipientProof   `json:"proof"`
}

type minecraftRunnerPublic struct {
	RunnerID     string                              `json:"runnerId"`
	State        string                              `json:"state"`
	SigningKeyID string                              `json:"signingKeyId"`
	AgeBinding   minecraftremote.AgeRecipientBinding `json:"ageBinding"`
	PairedAt     time.Time                           `json:"pairedAt"`
	UpdatedAt    time.Time                           `json:"updatedAt"`
}

func (s *Server) minecraftRunnerRepo() (minecraftRunnerRepository, bool) {
	repository, ok := s.repo.(minecraftRunnerRepository)
	return repository, ok
}

func (s *Server) createMinecraftRunnerPairing(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	var input minecraftRunnerPairingRequest
	if _, err := readMinecraftRunnerJSON(w, r, &input); err != nil || !minecraftRunnerAPIID.MatchString(input.RunnerID) || input.RunnerID == "local" {
		writeError(w, http.StatusBadRequest, "invalid_runner_request", "A valid Minecraft runner ID is required")
		return
	}
	repository, ok := s.minecraftRunnerRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable")
		return
	}
	codeBytes := make([]byte, 32)
	defer clear(codeBytes)
	if _, err := io.ReadFull(rand.Reader, codeBytes); err != nil {
		writeError(w, http.StatusServiceUnavailable, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable")
		return
	}
	code := base64.RawURLEncoding.EncodeToString(codeBytes)
	codeDigest := sha256.Sum256([]byte(code))
	now := time.Now().UTC()
	expiresAt := now.Add(store.MinecraftRunnerPairingLifetime)
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.runner.pairing.issue", Target: input.RunnerID, Result: "success"}
	_, err := repository.IssueMinecraftRunnerPairing(r.Context(), session.Subject, input.RunnerID,
		hex.EncodeToString(codeDigest[:]), expiresAt, now, event)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.pairing.issue", input.RunnerID, "failure")
		status, codeValue, message := http.StatusServiceUnavailable, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable"
		if errors.Is(err, store.ErrMinecraftRunnerExists) {
			status, codeValue, message = http.StatusConflict, "runner_exists", "This Minecraft runner ID is already paired"
		} else if errors.Is(err, store.ErrMinecraftRunnerLimit) {
			status, codeValue, message = http.StatusConflict, "runner_limit_reached", "The Minecraft runner limit has been reached"
		}
		writeError(w, status, codeValue, message)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		RunnerID    string    `json:"runnerId"`
		PairingCode string    `json:"pairingCode"`
		ExpiresAt   time.Time `json:"expiresAt"`
	}{RunnerID: input.RunnerID, PairingCode: code, ExpiresAt: expiresAt})
}

func (s *Server) listMinecraftRunners(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, false)
	if !ok {
		return
	}
	repository, ok := s.minecraftRunnerRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_inventory_unavailable", "Minecraft runner inventory is unavailable")
		return
	}
	items, err := repository.ListMinecraftRunners(r.Context(), session.Subject)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.list", "minecraft-runners", "failure")
		writeError(w, http.StatusServiceUnavailable, "runner_inventory_unavailable", "Minecraft runner inventory is unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.list", "minecraft-runners", "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft runner inventory could not be audited")
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) changeMinecraftRunnerState(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	runnerID := r.PathValue("runnerID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" {
		writeError(w, http.StatusNotFound, "runner_not_found", "Minecraft runner was not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_runner_request", "Minecraft runner state requests do not accept a body")
		return
	}
	var state string
	action := r.PathValue("action")
	switch action {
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
	repository, ok := s.minecraftRunnerRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_state_unavailable", "Minecraft runner state is unavailable")
		return
	}
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: "minecraft.runner." + action, Target: runnerID, Result: "success"}
	runner, err := repository.SetMinecraftRunnerState(r.Context(), session.Subject, runnerID, state, time.Now().UTC(), event)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner."+action, runnerID, "failure")
		status, codeValue, message := http.StatusServiceUnavailable, "runner_state_unavailable", "Minecraft runner state is unavailable"
		if errors.Is(err, store.ErrMinecraftRunnerUnavailable) {
			status, codeValue, message = http.StatusNotFound, "runner_not_found", "Minecraft runner was not found"
		} else if errors.Is(err, store.ErrMinecraftRunnerConflict) {
			status, codeValue, message = http.StatusConflict, "runner_state_conflict", "Minecraft runner cannot make that state transition"
		}
		writeError(w, status, codeValue, message)
		return
	}
	writeJSON(w, http.StatusOK, publicMinecraftRunner(runner))
}

func (s *Server) issueMinecraftRunnerPairingChallenge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if !s.allowMinecraftRunnerPairingRequest(w, r) {
		return
	}
	var input minecraftRunnerCandidateRequest
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || !validMinecraftRunnerCandidate(input, r.PathValue("runnerID")) {
		writeError(w, http.StatusBadRequest, "invalid_runner_request", "Minecraft runner pairing request is invalid")
		return
	}
	registration, err := candidateRegistration(input)
	if err != nil {
		writeError(w, http.StatusForbidden, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable or could not be verified")
		return
	}
	request, now, err := verifyMinecraftRunnerSignature(r, body, registration.PublicKey)
	if err != nil || hasMinecraftRunnerQuery(request) {
		writeError(w, http.StatusForbidden, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable or could not be verified")
		return
	}
	repository, ok := s.minecraftRunnerRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable")
		return
	}
	challenge, err := minecraftremote.NewAgeRecipientChallenge(input.AgeBinding, now, 5*time.Minute)
	if err != nil {
		writeError(w, http.StatusForbidden, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable or could not be verified")
		return
	}
	if placementPrivateKey, placementPublicKey, available := s.minecraftPlacementSigningKeyPair(); available {
		challenge.PlacementSigningKeyID = minecraftremote.Ed25519KeyID(placementPublicKey)
		challenge.PlacementSigningPublicKey = base64.RawURLEncoding.EncodeToString(placementPublicKey)
		clear(placementPrivateKey)
		clear(placementPublicKey)
	}
	if len(s.minecraftTransferSigningPublicKey) == ed25519.PublicKeySize {
		challenge.TransferSigningKeyID = minecraftremote.Ed25519KeyID(s.minecraftTransferSigningPublicKey)
		challenge.TransferSigningPublicKey = base64.RawURLEncoding.EncodeToString(s.minecraftTransferSigningPublicKey)
		if s.minecraftTransferAgeBinding != nil {
			binding := *s.minecraftTransferAgeBinding
			challenge.HomeOSTransferRecipientBinding = &binding
			challenge.HomeOSTransferRecipientBindingSignature = s.minecraftTransferAgeBindingSignature
		}
	}
	pairingCodeBytes := []byte(input.PairingCode)
	codeDigest := sha256.Sum256(pairingCodeBytes)
	clear(pairingCodeBytes)
	input.PairingCode = ""
	event := store.AuditEvent{RequestID: request.RequestID, DeviceID: registration.ID,
		Action: "minecraft.runner.pairing.challenge", Target: registration.ID, Result: "success"}
	if err := repository.BindMinecraftRunnerPairingChallenge(r.Context(), hex.EncodeToString(codeDigest[:]), registration, challenge, now,
		event); err != nil {
		if errors.Is(err, store.ErrMinecraftRunnerUnavailable) {
			writeError(w, http.StatusForbidden, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable or could not be verified")
		} else {
			writeError(w, http.StatusServiceUnavailable, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable")
		}
		return
	}
	writeJSON(w, http.StatusOK, challenge)
}

func (s *Server) redeemMinecraftRunnerPairing(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if !s.allowMinecraftRunnerPairingRequest(w, r) {
		return
	}
	var input minecraftRunnerRedeemRequest
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || !validMinecraftRunnerCandidate(minecraftRunnerCandidateRequest{
		RunnerID: input.RunnerID, PairingCode: input.PairingCode, PublicKey: input.PublicKey,
		AgeBinding: input.AgeBinding, AgeBindingSignature: input.AgeBindingSignature,
	}, r.PathValue("runnerID")) {
		writeError(w, http.StatusBadRequest, "invalid_runner_request", "Minecraft runner pairing request is invalid")
		return
	}
	candidate := minecraftRunnerCandidateRequest{RunnerID: input.RunnerID, PairingCode: input.PairingCode,
		PublicKey: input.PublicKey, AgeBinding: input.AgeBinding, AgeBindingSignature: input.AgeBindingSignature}
	registration, err := candidateRegistration(candidate)
	if err != nil {
		writeError(w, http.StatusForbidden, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable or could not be verified")
		return
	}
	request, now, err := verifyMinecraftRunnerSignature(r, body, registration.PublicKey)
	if err != nil || hasMinecraftRunnerQuery(request) {
		writeError(w, http.StatusForbidden, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable or could not be verified")
		return
	}
	repository, ok := s.minecraftRunnerRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable")
		return
	}
	pairingCodeBytes := []byte(input.PairingCode)
	codeDigest := sha256.Sum256(pairingCodeBytes)
	clear(pairingCodeBytes)
	input.PairingCode = ""
	event := store.AuditEvent{RequestID: request.RequestID, DeviceID: registration.ID,
		Action: "minecraft.runner.pairing.redeem", Target: registration.ID, Result: "success"}
	runner, err := repository.RedeemMinecraftRunnerPairing(r.Context(), hex.EncodeToString(codeDigest[:]), registration, input.Proof, now, event)
	if err != nil {
		if errors.Is(err, store.ErrMinecraftRunnerUnavailable) || errors.Is(err, store.ErrMinecraftRunnerExists) {
			writeError(w, http.StatusForbidden, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable or could not be verified")
		} else {
			writeError(w, http.StatusServiceUnavailable, "runner_pairing_unavailable", "Minecraft runner pairing is unavailable")
		}
		return
	}
	writeJSON(w, http.StatusCreated, publicMinecraftRunner(runner))
}

func (s *Server) authorizeMinecraftRunnerOwner(w http.ResponseWriter, r *http.Request, mutating bool) (auth.Session, store.Device, bool) {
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
		if auditErr := s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.access.denied", "minecraft-runners", "denied"); auditErr != nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft runner access decision could not be audited")
			return auth.Session{}, store.Device{}, false
		}
		writeError(w, http.StatusForbidden, "owner_required", "Only the household owner can manage Minecraft runners")
		return auth.Session{}, store.Device{}, false
	}
	return session, device, true
}

func readMinecraftRunnerJSON(w http.ResponseWriter, r *http.Request, target any) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMinecraftRunnerPairingBody)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) == 0 || len(body) > maxMinecraftRunnerPairingBody {
		return nil, errors.New("Minecraft runner request body is invalid")
	}
	if err := manifest.ValidateJSON(body); err != nil {
		return nil, errors.New("Minecraft runner request JSON is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return nil, errors.New("Minecraft runner request JSON is invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("Minecraft runner request JSON has trailing data")
	}
	return body, nil
}

func validMinecraftRunnerCandidate(input minecraftRunnerCandidateRequest, expectedID string) bool {
	if !minecraftRunnerAPIID.MatchString(expectedID) || expectedID == "local" || input.RunnerID != expectedID ||
		len(input.PairingCode) != 43 || len(input.PublicKey) != 43 || len(input.AgeBindingSignature) == 0 || len(input.AgeBindingSignature) > minecraftremote.MaxEncodedSignatureBytes {
		return false
	}
	code, codeErr := base64.RawURLEncoding.Strict().DecodeString(input.PairingCode)
	defer clear(code)
	publicKey, keyErr := base64.RawURLEncoding.Strict().DecodeString(input.PublicKey)
	signature, signatureErr := base64.RawURLEncoding.Strict().DecodeString(input.AgeBindingSignature)
	return codeErr == nil && len(code) == 32 && base64.RawURLEncoding.EncodeToString(code) == input.PairingCode &&
		keyErr == nil && len(publicKey) == ed25519.PublicKeySize && base64.RawURLEncoding.EncodeToString(publicKey) == input.PublicKey &&
		signatureErr == nil && len(signature) == ed25519.SignatureSize &&
		base64.RawURLEncoding.EncodeToString(signature) == input.AgeBindingSignature &&
		input.AgeBinding.EntityID == expectedID && input.AgeBinding.SigningKeyID == minecraftremote.Ed25519KeyID(publicKey)
}

func candidateRegistration(input minecraftRunnerCandidateRequest) (store.MinecraftRunnerRegistration, error) {
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(input.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(publicKey) != input.PublicKey {
		return store.MinecraftRunnerRegistration{}, errors.New("Minecraft runner public key is invalid")
	}
	return store.MinecraftRunnerRegistration{ID: input.RunnerID, PublicKey: ed25519.PublicKey(publicKey),
		AgeBinding: input.AgeBinding, AgeBindingSignature: input.AgeBindingSignature}, nil
}

func verifyMinecraftRunnerSignature(r *http.Request, body []byte, publicKey ed25519.PublicKey) (minecraftremote.Request, time.Time, error) {
	requestIDs := r.Header.Values("X-HomeOS-Request-ID")
	timestamps := r.Header.Values("X-HomeOS-Timestamp")
	signatures := r.Header.Values("X-HomeOS-Runner-Signature")
	if len(requestIDs) != 1 || len(timestamps) != 1 || len(signatures) != 1 || len(body) > minecraftremote.MaxRequestBodyBytes {
		return minecraftremote.Request{}, time.Time{}, errors.New("Minecraft runner proof headers are invalid")
	}
	timestamp, err := strconv.ParseInt(timestamps[0], 10, 64)
	if err != nil || timestamp <= 0 || strconv.FormatInt(timestamp, 10) != timestamps[0] {
		return minecraftremote.Request{}, time.Time{}, errors.New("Minecraft runner timestamp is invalid")
	}
	request := minecraftremote.Request{Method: r.Method, EscapedPath: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery,
		QueryPresent: r.URL.ForceQuery || r.URL.RawQuery != "", Timestamp: timestamp, RequestID: requestIDs[0], Body: body}
	now := time.Now().UTC()
	if err := minecraftremote.VerifyRequest(request, minecraftremote.Signature(signatures[0]), publicKey, now); err != nil {
		return minecraftremote.Request{}, time.Time{}, err
	}
	return request, now, nil
}

func hasMinecraftRunnerQuery(request minecraftremote.Request) bool {
	return request.QueryPresent || request.RawQuery != ""
}

func publicMinecraftRunner(runner store.MinecraftRunner) minecraftRunnerPublic {
	return minecraftRunnerPublic{RunnerID: runner.ID, State: runner.State, SigningKeyID: runner.SigningKeyID,
		AgeBinding: runner.AgeBinding, PairedAt: runner.PairedAt, UpdatedAt: runner.UpdatedAt}
}
