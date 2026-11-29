package api

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"homeos/internal/store"
)

type minecraftTargetAttestationKeyRepository interface {
	PinMinecraftTargetAttestationKey(context.Context, store.MinecraftTargetAttestationKeyRequest) (store.MinecraftTargetAttestationKey, bool, error)
	RotateMinecraftTargetAttestationKey(context.Context, store.MinecraftTargetAttestationKeyRequest) (store.MinecraftTargetAttestationKey, bool, error)
	GetMinecraftTargetAttestationKey(context.Context, string, string) (store.MinecraftTargetAttestationKey, error)
}

type minecraftTargetAttestationKeyRequest struct {
	PublicKey    string `json:"publicKey"`
	Fingerprint  string `json:"fingerprint"`
	Confirmation string `json:"confirmation"`
}

type minecraftTargetAttestationKeyRotationRequest struct {
	PublicKey           string `json:"publicKey"`
	Fingerprint         string `json:"fingerprint"`
	ExpectedKeyID       string `json:"expectedKeyId"`
	ExpectedFingerprint string `json:"expectedFingerprint"`
	Confirmation        string `json:"confirmation"`
}

type minecraftTargetAttestationKeyResponse struct {
	RunnerID    string    `json:"runnerId"`
	KeyID       string    `json:"keyId"`
	Fingerprint string    `json:"fingerprint"`
	PublicKey   string    `json:"publicKey,omitempty"`
	PinnedAt    time.Time `json:"pinnedAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
	Replayed    bool      `json:"replayed"`
}

func (s *Server) pinMinecraftTargetAttestationKey(w http.ResponseWriter, r *http.Request) {
	s.mutateMinecraftTargetAttestationKey(w, r, false)
}

func (s *Server) rotateMinecraftTargetAttestationKey(w http.ResponseWriter, r *http.Request) {
	s.mutateMinecraftTargetAttestationKey(w, r, true)
}

func (s *Server) mutateMinecraftTargetAttestationKey(w http.ResponseWriter, r *http.Request, rotate bool) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_target_attestation_key", "Target attestation key requests do not accept query parameters")
		return
	}
	runnerID := r.PathValue("runnerID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" {
		writeError(w, http.StatusNotFound, "minecraft_runner_not_found", "Minecraft runner was not found")
		return
	}
	requestKey, ok := idempotencyKey(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var encodedKey, fingerprint, confirmation, expectedID, expectedFingerprint string
	var body []byte
	var err error
	if rotate {
		var input minecraftTargetAttestationKeyRotationRequest
		body, err = readMinecraftRunnerJSON(w, r, &input)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_target_attestation_key", "The target key and exact rotation confirmation are required")
			return
		}
		encodedKey, fingerprint, confirmation = input.PublicKey, input.Fingerprint, input.Confirmation
		expectedID, expectedFingerprint = input.ExpectedKeyID, input.ExpectedFingerprint
	} else {
		var input minecraftTargetAttestationKeyRequest
		body, err = readMinecraftRunnerJSON(w, r, &input)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_target_attestation_key", "The target key and exact fingerprint confirmation are required")
			return
		}
		encodedKey, fingerprint, confirmation = input.PublicKey, input.Fingerprint, input.Confirmation
	}
	defer clear(body)
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(encodedKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(publicKey) != encodedKey {
		writeError(w, http.StatusBadRequest, "invalid_target_attestation_key", "The target public key encoding is invalid")
		return
	}
	key := ed25519.PublicKey(publicKey)
	if fingerprint != store.MinecraftTargetAttestationFingerprint(key) {
		writeError(w, http.StatusBadRequest, "target_fingerprint_mismatch", "The displayed fingerprint does not match the target public key")
		return
	}
	expectedConfirmation := "PIN " + runnerID + " " + fingerprint
	if rotate {
		oldKey, decodeErr := hex.DecodeString(expectedID)
		if decodeErr != nil || len(oldKey) != ed25519.PublicKeySize || hex.EncodeToString(oldKey) != expectedID ||
			expectedFingerprint != "SHA256:"+expectedID || expectedID == store.MinecraftTargetAttestationKeyID(key) {
			writeError(w, http.StatusBadRequest, "invalid_target_attestation_rotation", "The exact currently pinned fingerprint and a different replacement key are required")
			return
		}
		expectedConfirmation = "ROTATE " + runnerID + " " + expectedFingerprint + " TO " + fingerprint
	}
	if confirmation != expectedConfirmation {
		writeError(w, http.StatusBadRequest, "invalid_target_attestation_confirmation", "The exact key pin or rotation confirmation phrase is required")
		return
	}
	operation := "pin"
	action := "minecraft.target_attestation_key.pin"
	if rotate {
		operation = "rotate"
		action = "minecraft.target_attestation_key.rotate"
	}
	digest := sha256.Sum256(append([]byte("homeos:minecraft-target-attestation:"+operation+":v1\x00"), body...))
	repository, ok := s.repo.(minecraftTargetAttestationKeyRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "target_attestation_key_unavailable", "Minecraft target trust management is unavailable")
		return
	}
	event := store.AuditEvent{RequestID: r.Header.Get("X-HomeOS-Request-ID"), ActorSubject: session.Subject,
		DeviceID: device.ID, Action: action, Target: runnerID, Result: "success"}
	request := store.MinecraftTargetAttestationKeyRequest{OwnerSubject: session.Subject, DeviceID: device.ID,
		RunnerID: runnerID, PublicKey: key, Fingerprint: fingerprint, Confirmation: confirmation,
		ExpectedKeyID: expectedID, ExpectedFingerprint: expectedFingerprint, RequestKey: requestKey,
		RequestDigest: hex.EncodeToString(digest[:]), Now: time.Now().UTC(), Audit: event}
	var record store.MinecraftTargetAttestationKey
	var replayed bool
	if rotate {
		record, replayed, err = repository.RotateMinecraftTargetAttestationKey(r.Context(), request)
	} else {
		record, replayed, err = repository.PinMinecraftTargetAttestationKey(r.Context(), request)
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrMinecraftTargetAttestationActive):
			writeError(w, http.StatusConflict, "target_attestation_rotation_blocked", "Finish or safely cancel active Minecraft placement and transfer work before rotating the target key")
		case errors.Is(err, store.ErrMinecraftTargetAttestationConflict):
			writeError(w, http.StatusConflict, "target_attestation_key_conflict", "The pinned target key changed or this idempotency key belongs to another request")
		case errors.Is(err, store.ErrMinecraftRunnerUnavailable):
			writeError(w, http.StatusNotFound, "minecraft_runner_not_found", "Minecraft runner was not found")
		default:
			writeError(w, http.StatusServiceUnavailable, "target_attestation_key_unavailable", "The target key pin could not be safely saved and audited")
		}
		return
	}
	status := http.StatusCreated
	if replayed {
		status = http.StatusOK
	}
	writeJSON(w, status, minecraftTargetAttestationKeyResponse{RunnerID: record.RunnerID, KeyID: record.KeyID,
		Fingerprint: record.Fingerprint, PinnedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt, Replayed: replayed})
}

func (s *Server) getMinecraftTargetAttestationKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, _, ok := s.authorizeMinecraftRunnerOwner(w, r, false)
	if !ok {
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_target_attestation_key", "Target attestation key requests do not accept query parameters")
		return
	}
	runnerID := r.PathValue("runnerID")
	repository, ok := s.repo.(minecraftTargetAttestationKeyRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "target_attestation_key_unavailable", "Minecraft target trust management is unavailable")
		return
	}
	record, err := repository.GetMinecraftTargetAttestationKey(r.Context(), session.Subject, runnerID)
	if err != nil {
		writeError(w, http.StatusNotFound, "target_attestation_key_not_found", "No target attestation key is pinned for this runner")
		return
	}
	writeJSON(w, http.StatusOK, minecraftTargetAttestationKeyResponse{RunnerID: record.RunnerID, KeyID: record.KeyID,
		Fingerprint: record.Fingerprint, PublicKey: base64.RawURLEncoding.EncodeToString(record.PublicKey),
		PinnedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt})
}
