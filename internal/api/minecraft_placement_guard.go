package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"

	"homeos/internal/hostrpc"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

// minecraftPlacementReader is deliberately optional so API repositories that
// are used only for unrelated features do not need to expose placement data.
type minecraftPlacementReader interface {
	GetMinecraftPlacement(context.Context, string, string) (minecraftremote.Placement, error)
}

type minecraftPlacementInitializer interface {
	CreateInitialMinecraftPlacement(context.Context, store.MinecraftPlacementCreateRequest, time.Time) (store.MinecraftPlacementJob, bool, error)
}

type minecraftPlacementGateHostCaller interface {
	CallMinecraftPlacementGate(context.Context, hostrpc.Operation, hostrpc.MinecraftPlacementGateState, string) (hostrpc.Response, error)
}

func (s *Server) requireLocalMinecraftPlacement(w http.ResponseWriter, ctx context.Context, ownerSubject, profileID string) bool {
	reader, ok := s.repo.(minecraftPlacementReader)
	if !ok || reader == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server ownership could not be verified")
		return false
	}
	placement, err := reader.GetMinecraftPlacement(ctx, ownerSubject, profileID)
	if err != nil {
		// A missing or unreadable row means local ownership has not been proven.
		// Do not expose whether a profile belongs to another HomeOS owner.
		if errors.Is(err, store.ErrMinecraftPlacementNotFound) {
			writeError(w, http.StatusConflict, "minecraft_placement_uninitialized", "The household owner must initialize local ownership before controlling this server")
			return false
		}
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server ownership could not be verified")
		return false
	}
	if minecraftremote.ValidatePlacement(placement) != nil || placement.ProfileID != profileID {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server ownership could not be verified")
		return false
	}
	if placement.Phase != minecraftremote.PhaseIdle || placement.ActiveLocation != minecraftremote.LocationLocal ||
		placement.PendingLocation != "" || placement.RuntimeState == minecraftremote.RuntimeUnknown {
		writeError(w, http.StatusConflict, "minecraft_server_not_locally_owned", "Minecraft server is remote, transitioning, or its location is uncertain")
		return false
	}
	return true
}

func (s *Server) initializeMinecraftServerPlacement(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	profileID := r.PathValue("profileID")
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", "invalid-profile-id", "failure")
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusBadRequest, "invalid_minecraft_placement_request", "Minecraft placement initialization does not accept a body")
		return
	}
	profiles, err := s.readMinecraftServerProfiles(r.Context())
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "The selected local Minecraft profile could not be verified")
		return
	}
	activeCount, targetFound, targetReady := 0, false, false
	activeProfileID := ""
	for _, profile := range profiles {
		if profile.Active {
			activeCount++
			activeProfileID = profile.ProfileID
		}
		if profile.ProfileID == profileID {
			targetFound = true
			targetReady = profile.Available && profile.InstallState == "ready"
		}
	}
	if activeCount != 1 || !hearthside.ValidateMinecraftServerProfileID(activeProfileID) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "The selected local Minecraft profile could not be verified")
		return
	}
	if !targetFound {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	selectedTarget := profileID == activeProfileID
	if !selectedTarget && !s.requireLocalMinecraftPlacement(w, r.Context(), session.Subject, activeProfileID) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		return
	}
	if !targetReady {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusConflict, "minecraft_profile_not_ready", "Only a ready Hearthside profile can be initialized as local")
		return
	}
	now := time.Now().UTC()
	if selectedTarget && !s.requireFreshStoppedMinecraftStatus(w, r.Context()) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		return
	}
	initializer, ok := s.repo.(minecraftPlacementInitializer)
	if !ok || initializer == nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft local ownership initialization is unavailable")
		return
	}
	reader, ok := s.repo.(minecraftPlacementReader)
	if !ok || reader == nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft local ownership initialization is unavailable")
		return
	}
	existing, placementErr := reader.GetMinecraftPlacement(r.Context(), session.Subject, profileID)
	initialPlacementNeeded := errors.Is(placementErr, store.ErrMinecraftPlacementNotFound)
	if placementErr != nil && !initialPlacementNeeded {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft local ownership initialization is unavailable")
		return
	}
	if !initialPlacementNeeded {
		if existing.ProfileID != profileID || minecraftremote.ValidatePlacement(existing) != nil {
			_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
			writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft local ownership could not be verified")
			return
		}
		if existing.ActiveLocation != minecraftremote.LocationLocal || existing.Phase != minecraftremote.PhaseIdle ||
			existing.PendingLocation != "" || existing.RuntimeState == minecraftremote.RuntimeUnknown ||
			(!selectedTarget && existing.RuntimeState != minecraftremote.RuntimeStopped) {
			_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
			writeError(w, http.StatusConflict, "minecraft_server_not_locally_owned", "The current server placement cannot be initialized or reset")
			return
		}
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize.request", profileID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft local ownership initialization could not be recorded")
		return
	}
	if initialPlacementNeeded && selectedTarget {
		initialGateState := hostrpc.MinecraftPlacementGateState{
			Schema: 1, ProfileID: profileID, ActiveLocation: minecraftremote.LocationLocal,
			RuntimeState: minecraftremote.RuntimeStopped, Phase: minecraftremote.PhaseIdle, Epoch: 1, Revision: 1,
		}
		if err := s.callMinecraftPlacementGate(r.Context(), hostrpc.ProvisionMinecraftPlacementGate, initialGateState); err != nil {
			_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
			writeError(w, http.StatusServiceUnavailable, "minecraft_placement_gate_unavailable", "The local server gate could not be safely initialized; retry the same request after resolving the local server state")
			return
		}
	}
	requestDigest := sha256.Sum256([]byte("homeos:minecraft-placement.initialize:v1\x00" + profileID))
	job, replay, err := initializer.CreateInitialMinecraftPlacement(r.Context(), store.MinecraftPlacementCreateRequest{
		OwnerSubject: session.Subject, DeviceID: device.ID, ProfileID: profileID,
		RequestID: r.Header.Get("X-HomeOS-Request-ID"), RequestKey: requestKey,
		RequestDigest: hex.EncodeToString(requestDigest[:]), Running: false,
	}, now)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		if errors.Is(err, store.ErrMinecraftPlacementConflict) {
			writeError(w, http.StatusConflict, "minecraft_placement_already_initialized", "This server profile already has a local ownership record")
		} else {
			writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft local ownership could not be initialized")
		}
		return
	}
	if job.ResultPlacement.ProfileID != profileID || minecraftremote.ValidatePlacement(job.ResultPlacement) != nil ||
		job.ResultPlacement.ActiveLocation != minecraftremote.LocationLocal || job.ResultPlacement.Phase != minecraftremote.PhaseIdle ||
		job.ResultPlacement.PendingLocation != "" || job.ResultPlacement.RuntimeState == minecraftremote.RuntimeUnknown ||
		(!selectedTarget && job.ResultPlacement.RuntimeState != minecraftremote.RuntimeStopped) ||
		(!replay && job.ResultPlacement.RuntimeState != minecraftremote.RuntimeStopped) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft local ownership could not be verified")
		return
	}
	current, err := reader.GetMinecraftPlacement(r.Context(), session.Subject, profileID)
	if err != nil || current.ProfileID != profileID || minecraftremote.ValidatePlacement(current) != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "The saved local server ownership could not be verified")
		return
	}
	if current.ActiveLocation != minecraftremote.LocationLocal || current.Phase != minecraftremote.PhaseIdle || current.PendingLocation != "" ||
		current.RuntimeState == minecraftremote.RuntimeUnknown {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
		writeError(w, http.StatusConflict, "minecraft_server_not_locally_owned", "The current server placement cannot be initialized or reset")
		return
	}
	gateOperation := hostrpc.WriteMinecraftPlacementGate
	if initialPlacementNeeded {
		gateOperation = hostrpc.ProvisionMinecraftPlacementGate
	}
	if selectedTarget {
		if err := s.callMinecraftPlacementGate(context.WithoutCancel(r.Context()), gateOperation,
			hostrpc.MinecraftPlacementGateProjection(current)); err != nil {
			_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.initialize", profileID, "failure")
			writeError(w, http.StatusServiceUnavailable, "minecraft_placement_gate_unavailable", "The saved local ownership does not match the server gate; retry after local recovery")
			return
		}
	}
	code := http.StatusCreated
	if replay {
		code = http.StatusOK
	}
	writeJSON(w, code, job.ResultPlacement)
}

func (s *Server) callMinecraftPlacementGate(ctx context.Context, operation hostrpc.Operation, state hostrpc.MinecraftPlacementGateState) error {
	caller, ok := s.host.(minecraftPlacementGateHostCaller)
	if !ok || caller == nil {
		return errors.New("Minecraft placement gate is unavailable")
	}
	requestID, err := randomMinecraftRequestID()
	if err != nil {
		return errors.New("Minecraft placement gate request ID could not be generated")
	}
	callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	response, err := caller.CallMinecraftPlacementGate(callCtx, operation, state, requestID)
	if err != nil || !response.OK {
		return errors.New("Minecraft placement gate call failed")
	}
	return nil
}

func (s *Server) requireFreshStoppedMinecraftStatus(w http.ResponseWriter, ctx context.Context) bool {
	if s.minecraftStatus == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "The local Minecraft runtime state could not be verified")
		return false
	}
	readCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	status, err := s.minecraftStatus.Read(readCtx)
	now := time.Now().UTC()
	if err != nil || status.Validate() != nil || status.ObservedAt.After(now.Add(5*time.Second)) || now.Sub(status.ObservedAt) > 30*time.Second {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "The local Minecraft runtime state could not be verified")
		return false
	}
	if status.State != "stopped" {
		writeError(w, http.StatusConflict, "minecraft_server_must_be_stopped", "Stop the local Minecraft server before switching profiles")
		return false
	}
	return true
}

func (s *Server) requireActiveLocalMinecraftPlacement(w http.ResponseWriter, r *http.Request, ownerSubject string) (string, bool) {
	profiles, err := s.readMinecraftServerProfiles(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server ownership could not be verified")
		return "", false
	}
	active, count := "", 0
	for _, profile := range profiles {
		if profile.Active {
			active = profile.ProfileID
			count++
		}
	}
	if count != 1 || !hearthside.ValidateMinecraftServerProfileID(active) {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server ownership could not be verified")
		return "", false
	}
	if !s.requireLocalMinecraftPlacement(w, r.Context(), ownerSubject, active) {
		return "", false
	}
	return active, true
}

func (s *Server) readMinecraftServerProfiles(ctx context.Context) ([]hearthside.MinecraftServerProfile, error) {
	caller, ok := s.host.(minecraftBackupHostCaller)
	if !ok || caller == nil {
		return nil, errors.New("Hearthside profile reader is unavailable")
	}
	requestID, err := randomMinecraftRequestID()
	if err != nil {
		return nil, errors.New("Hearthside request ID could not be generated")
	}
	callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	response, err := caller.CallMinecraft(callCtx, hostrpc.ListMinecraftProfiles, "", "", requestID)
	if err != nil || !response.OK {
		return nil, errors.New("Hearthside profile list could not be read")
	}
	profiles, err := hearthside.DecodeMinecraftServerProfiles(response.Output)
	if err != nil {
		return nil, errors.New("Hearthside profile list is invalid")
	}
	return profiles, nil
}
