package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"net/http"
	"time"

	"homeos/internal/auth"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftRemoteReturnRepository interface {
	GetMinecraftPlacement(context.Context, string, string) (minecraftremote.Placement, error)
	BeginMinecraftRemoteReturn(context.Context, store.MinecraftRemoteReturnBeginRequest, time.Time) (store.MinecraftRemoteStopBeginResult, error)
}

type minecraftRemoteReturnRequest struct {
	TargetID         string `json:"targetId"`
	ExpectedRevision uint64 `json:"expectedRevision"`
	ExpectedEpoch    uint64 `json:"expectedEpoch"`
	Confirmation     string `json:"confirmation"`
}

// beginMinecraftRemoteReturn is a single-writer gate, not a complete transfer.
// It queues only the signed remote stop required before fresh backup/export.
func (s *Server) beginMinecraftRemoteReturn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	profileID := r.PathValue("profileID")
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "invalid_minecraft_return_request", "Minecraft return requests do not accept query parameters")
		return
	}
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, "invalid-profile-id")
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	requestKey, ok := idempotencyKey(r)
	if !ok {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input minecraftRemoteReturnRequest
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || !minecraftRunnerAPIID.MatchString(input.TargetID) || input.TargetID == "local" ||
		input.ExpectedRevision == 0 || input.ExpectedEpoch == 0 || input.ExpectedEpoch == math.MaxUint64 ||
		input.Confirmation != "RETURN "+profileID+" TO LOCAL" {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "invalid_minecraft_return_request", "The exact profile confirmation and expected placement are required")
		return
	}
	repository, ok := s.repo.(minecraftRemoteReturnRepository)
	if !ok || repository == nil {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_return_unavailable", "Minecraft return is unavailable")
		return
	}
	requestID := r.Header.Get("X-HomeOS-Request-ID")
	digest := sha256.Sum256(append([]byte("homeos:minecraft-placement.return:v1\x00"), body...))
	event := store.AuditEvent{RequestID: requestID, ActorSubject: session.Subject, DeviceID: device.ID,
		Action: "minecraft.placement.return.begin", Target: profileID, Result: "success"}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.return.request", profileID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft return request could not be recorded")
		return
	}
	request := store.MinecraftRemoteReturnBeginRequest{
		OwnerSubject: session.Subject, DeviceID: device.ID, RunnerID: input.TargetID, ProfileID: profileID,
		RequestID: requestID, RequestKey: requestKey, RequestDigest: hex.EncodeToString(digest[:]),
		ExpectedRevision: input.ExpectedRevision, ExpectedEpoch: input.ExpectedEpoch, LocalStopped: true, Audit: event,
	}
	now := time.Now().UTC()
	result, err := repository.BeginMinecraftRemoteReturn(r.Context(), request, now)
	if err == nil {
		if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
			_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.return.gate-sync", profileID, "failure")
			writeMinecraftRemoteStopGateRepairRequired(w)
			return
		}
		s.writeMinecraftRemoteStopResponse(w, http.StatusOK, result)
		return
	}
	if !errors.Is(err, store.ErrMinecraftRemoteJobUnavailable) {
		s.writeMinecraftRemoteReturnBeginError(w, r, session, device, profileID, err)
		return
	}
	placement, err := repository.GetMinecraftPlacement(r.Context(), session.Subject, profileID)
	if err != nil || minecraftremote.ValidatePlacement(placement) != nil || placement.ProfileID != profileID {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server placement could not be verified")
		return
	}
	if placement.Revision != input.ExpectedRevision || placement.Epoch != input.ExpectedEpoch ||
		placement.ActiveLocation != minecraftremote.LocationRemote || placement.TargetID != input.TargetID ||
		placement.Phase != minecraftremote.PhaseIdle || placement.PendingLocation != "" ||
		(placement.RuntimeState != minecraftremote.RuntimeRunning && placement.RuntimeState != minecraftremote.RuntimeStopped) ||
		placement.JobID != "" || placement.JobKind != "" {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusConflict, "minecraft_return_conflict", "Minecraft server placement changed or is not eligible for return")
		return
	}
	selectedProfileID, err := s.selectedMinecraftServerProfile(r.Context())
	if err != nil || selectedProfileID != profileID {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusConflict, "minecraft_return_conflict", "The selected local profile changed; refresh placement before returning")
		return
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeMinecraftRemoteStopGateRepairRequired(w)
		return
	}
	if !s.requireFreshStoppedMinecraftStatus(w, r.Context()) {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		return
	}
	privateKey, publicKey, keyAvailable := s.minecraftPlacementSigningKeyPair()
	if !keyAvailable {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_return_unavailable", "Minecraft return is unavailable")
		return
	}
	defer clear(privateKey)
	defer clear(publicKey)
	workflowID, err := minecraftremote.NewRemoteStopPermitID()
	if err != nil {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_return_unavailable", "Minecraft return is unavailable")
		return
	}
	permitID, err := minecraftremote.NewRemoteStopPermitID()
	if err != nil {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_return_unavailable", "Minecraft return is unavailable")
		return
	}
	permitNow := time.Now().UTC()
	permit, err := minecraftremote.NewRemoteStopPermit(placement.OwnerID, input.TargetID, profileID, workflowID,
		input.ExpectedEpoch+1, permitNow, permitNow.Add(minecraftremote.MaxRemoteStopPermitLifetime), permitID, publicKey)
	if err != nil {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_return_unavailable", "Minecraft return is unavailable")
		return
	}
	signature, err := minecraftremote.SignRemoteStopPermit(permit, privateKey)
	if err != nil {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_return_unavailable", "Minecraft return is unavailable")
		return
	}
	verified, err := minecraftremote.VerifyRemoteStopPermit(permit, signature, publicKey, minecraftremote.RemoteStopPermitExpectation{
		OwnerID: placement.OwnerID, TargetID: input.TargetID, ProfileID: profileID, JobID: workflowID, Epoch: input.ExpectedEpoch + 1,
	}, permitNow)
	if err != nil {
		s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_return_unavailable", "Minecraft return is unavailable")
		return
	}
	request.VerifiedPermit = &verified
	result, err = repository.BeginMinecraftRemoteReturn(r.Context(), request, permitNow)
	if err != nil {
		s.writeMinecraftRemoteReturnBeginError(w, r, session, device, profileID, err)
		return
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.return.gate-sync", profileID, "failure")
		writeMinecraftRemoteStopGateRepairRequired(w)
		return
	}
	s.writeMinecraftRemoteStopResponse(w, http.StatusAccepted, result)
}

func (s *Server) completeMinecraftRemoteReturnStop(w http.ResponseWriter, r *http.Request, request minecraftremote.Request,
	authentication store.MinecraftRunnerAuthentication, input minecraftRemoteStopResultRequest, stored store.MinecraftRemoteJob) bool {
	repository, ok := s.repo.(interface {
		CompleteMinecraftRemoteReturnStop(context.Context, store.MinecraftRemoteStopCompletionRequest, time.Time) (store.MinecraftRemoteStopCompletionResult, error)
	})
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "runner_job_unavailable", "Minecraft return stop result is unavailable")
		return true
	}
	if stored.State != store.MinecraftRemoteJobSucceeded {
		selectedProfileID, err := s.selectedMinecraftServerProfile(r.Context())
		if err != nil || selectedProfileID != input.ProfileID {
			writeError(w, http.StatusConflict, "minecraft_return_conflict", "The selected local profile changed before return stop confirmation")
			return true
		}
		if !s.requireFreshStoppedMinecraftStatus(w, r.Context()) {
			return true
		}
	}
	completed, err := repository.CompleteMinecraftRemoteReturnStop(r.Context(), store.MinecraftRemoteStopCompletionRequest{
		Proof: minecraftRunnerNodeProof(authentication.RunnerID, request), JobID: r.PathValue("jobID"), LeaseID: input.LeaseID,
		Result: store.MinecraftRemoteJobResult{Code: input.Code, RuntimeState: input.RuntimeState,
			WorkloadEpoch: input.WorkloadEpoch, ProfileID: input.ProfileID},
	}, time.Now().UTC())
	if err != nil {
		writeMinecraftRunnerControlStoreError(w, err, "runner_job_unavailable")
		return true
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), authentication.OwnerSubject, input.ProfileID); err != nil {
		writeMinecraftRemoteStopGateRepairRequired(w)
		return true
	}
	s.writeMinecraftRemoteStopResponse(w, http.StatusOK, store.MinecraftRemoteStopBeginResult{
		PlacementJob: completed.PlacementJob, RemoteJob: completed.RemoteJob, Replayed: completed.Replayed,
	})
	return true
}

func (s *Server) writeMinecraftRemoteReturnBeginError(w http.ResponseWriter, r *http.Request, session auth.Session,
	device store.Device, profileID string, err error) {
	s.failMinecraftRemoteReturnRequest(r.Context(), r, session, device, profileID)
	switch {
	case errors.Is(err, store.ErrMinecraftRunnerUnavailable):
		writeError(w, http.StatusNotFound, "minecraft_runner_not_found", "Minecraft runner was not found")
	case errors.Is(err, store.ErrMinecraftPlacementNotFound):
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
	case errors.Is(err, store.ErrMinecraftRemoteJobConflict), errors.Is(err, store.ErrMinecraftPlacementConflict):
		writeError(w, http.StatusConflict, "minecraft_return_conflict", "Minecraft server placement changed or is not eligible for return")
	default:
		writeError(w, http.StatusServiceUnavailable, "minecraft_return_unavailable", "Minecraft return is unavailable")
	}
}

func (s *Server) failMinecraftRemoteReturnRequest(ctx context.Context, r *http.Request, session auth.Session,
	device store.Device, profileID string) {
	if profileID == "" {
		profileID = "minecraft-server-profile"
	}
	_ = s.recordAPIAction(ctx, r, session, device, "minecraft.placement.return.begin", profileID, "failure")
}
