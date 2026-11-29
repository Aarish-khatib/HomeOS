package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"homeos/internal/authz"
	"homeos/internal/hostrpc"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftBackupHostCaller interface {
	CallMinecraft(context.Context, hostrpc.Operation, string, string, string) (hostrpc.Response, error)
}

type minecraftProfileUpdateHostCaller interface {
	CallMinecraftProfileUpdate(context.Context, hostrpc.Operation, string, string, string, string, string, string, string) (hostrpc.Response, error)
}

type restoreMinecraftBackupRequest struct {
	ConfirmBackupID string `json:"confirmBackupId"`
}

type selectMinecraftServerProfileRequest struct {
	ConfirmProfileID string `json:"confirmProfileId"`
}

type applyMinecraftServerProfileUpdateRequest struct {
	SourceManifestDigest      string `json:"sourceManifestDigest"`
	TargetSoftwareVersion     string `json:"targetSoftwareVersion"`
	ArtifactChecksumAlgorithm string `json:"artifactChecksumAlgorithm"`
	ArtifactChecksum          string `json:"artifactChecksum"`
	ConfirmTarget             string `json:"confirmTarget"`
}

func (s *Server) previewMinecraftServerProfileUpdate(w http.ResponseWriter, r *http.Request) {
	session, _, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, false)
	if !ok {
		return
	}
	profileID := r.PathValue("profileID")
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	if !s.requireLocalMinecraftPlacement(w, r.Context(), session.Subject, profileID) {
		return
	}
	caller, ok := s.host.(minecraftProfileUpdateHostCaller)
	if !ok || caller == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profile_update_unavailable", "Minecraft profile updates are unavailable")
		return
	}
	requestID, err := randomMinecraftRequestID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_profile_update_unavailable", "Minecraft update preview is unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	response, err := caller.CallMinecraftProfileUpdate(ctx, hostrpc.PreviewMinecraftProfileUpdate, profileID, "", "", "", "", "", requestID)
	if err != nil || !response.OK {
		writeError(w, http.StatusBadGateway, "minecraft_profile_update_unavailable", "Minecraft update preview could not be resolved")
		return
	}
	preview, err := hearthside.DecodeMinecraftProfileUpdatePreview(response.Output, profileID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "minecraft_profile_update_invalid", "Minecraft update preview was invalid")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"moduleId": "minecraft", "preview": preview, "observedAt": time.Now().UTC()})
}

func (s *Server) applyMinecraftServerProfileUpdate(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	profileID := r.PathValue("profileID")
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.update", "invalid-profile-id", "failure")
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	_, keyOK := idempotencyKey(r)
	var input applyMinecraftServerProfileUpdateRequest
	if !keyOK || decodeJSONBody(w, r, &input) != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.update", profileID, "failure")
		writeError(w, http.StatusBadRequest, "minecraft_profile_update_confirmation_required", "A valid idempotency key and exact target confirmation are required")
		return
	}
	if hearthside.ValidateMinecraftProfileUpdateInput(profileID, input.SourceManifestDigest, input.TargetSoftwareVersion,
		input.ArtifactChecksumAlgorithm, input.ArtifactChecksum, input.ConfirmTarget) != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.update", profileID, "failure")
		writeError(w, http.StatusBadRequest, "minecraft_profile_update_confirmation_required", "The pinned source, target, and provider checksum are invalid")
		return
	}
	if !s.requireLocalMinecraftPlacement(w, r.Context(), session.Subject, profileID) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.update", profileID, "failure")
		return
	}
	// The provider checksum and source digest are part of the confirmed input
	// fingerprint used by Hearthside's deterministic successor identity.
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.update.request", profileID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft profile update could not be recorded")
		return
	}
	caller, ok := s.host.(minecraftProfileUpdateHostCaller)
	if !ok || caller == nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.update", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_profile_update_unavailable", "Minecraft profile update is unavailable")
		return
	}
	requestID, err := randomMinecraftRequestID()
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.update", profileID, "failure")
		writeError(w, http.StatusInternalServerError, "minecraft_profile_update_failed", "Minecraft profile update failed")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 32*time.Minute)
	defer cancel()
	response, err := caller.CallMinecraftProfileUpdate(ctx, hostrpc.ApplyMinecraftProfileUpdate, profileID, input.SourceManifestDigest,
		input.TargetSoftwareVersion, input.ArtifactChecksumAlgorithm, input.ArtifactChecksum, input.ConfirmTarget, requestID)
	if err != nil || !response.OK {
		_ = s.recordAPIAction(ctx, r, session, device, "minecraft.server-profile.update", profileID, "failure")
		writeError(w, http.StatusBadGateway, "minecraft_profile_update_failed", "Minecraft successor profile was not created")
		return
	}
	candidate, err := hearthside.DecodeMinecraftProfileUpdateCandidate(response.Output, profileID, input.TargetSoftwareVersion)
	if err != nil {
		_ = s.recordAPIAction(ctx, r, session, device, "minecraft.server-profile.update", profileID, "failure")
		writeError(w, http.StatusBadGateway, "minecraft_profile_update_invalid", "Minecraft successor profile response was invalid")
		return
	}
	if err := s.recordAPIAction(ctx, r, session, device, "minecraft.server-profile.update", candidate.ProfileID, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Successor profile was created but its result audit could not be recorded")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"moduleId": "minecraft", "candidate": candidate, "completed": true, "completedAt": time.Now().UTC()})
}

func (s *Server) listMinecraftBackups(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "minecraft", authz.Read, false); !ok {
		return
	}
	caller, ok := s.host.(minecraftBackupHostCaller)
	if !ok || caller == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_backup_unavailable", "Minecraft backup listing is unavailable")
		return
	}
	requestID, err := randomMinecraftRequestID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_backup_unavailable", "Minecraft backups could not be listed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	response, err := caller.CallMinecraft(ctx, hostrpc.ListMinecraftBackups, "", "", requestID)
	if err != nil || !response.OK {
		writeError(w, http.StatusBadGateway, "minecraft_backup_unavailable", "Minecraft backups could not be listed")
		return
	}
	backups, err := hearthside.DecodeMinecraftBackupList(response.Output)
	if err != nil {
		writeError(w, http.StatusBadGateway, "minecraft_backup_unavailable", "Minecraft backup information is invalid")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"moduleId": "minecraft", "backups": backups, "observedAt": time.Now().UTC()})
}

func (s *Server) listMinecraftServerProfiles(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "minecraft", authz.Read, false); !ok {
		return
	}
	caller, ok := s.host.(minecraftBackupHostCaller)
	if !ok || caller == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft server profile listing is unavailable")
		return
	}
	requestID, err := randomMinecraftRequestID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_profiles_unavailable", "Minecraft server profiles could not be listed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	response, err := caller.CallMinecraft(ctx, hostrpc.ListMinecraftProfiles, "", "", requestID)
	if err != nil || !response.OK {
		writeError(w, http.StatusBadGateway, "minecraft_profiles_unavailable", "Minecraft server profiles could not be listed")
		return
	}
	profiles, err := hearthside.DecodeMinecraftServerProfiles(response.Output)
	if err != nil {
		writeError(w, http.StatusBadGateway, "minecraft_profiles_invalid", "Minecraft server profile information is invalid")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"moduleId": "minecraft", "profiles": profiles, "observedAt": time.Now().UTC()})
}

func (s *Server) selectMinecraftServerProfile(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	profileID := r.PathValue("profileID")
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", "invalid-profile-id", "failure")
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	var input selectMinecraftServerProfileRequest
	if err := decodeJSONBody(w, r, &input); err != nil || input.ConfirmProfileID != profileID {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusBadRequest, "minecraft_profile_confirmation_required", "Confirm the exact profile ID before switching")
		return
	}
	profiles, profileErr := s.readMinecraftServerProfiles(r.Context())
	if profileErr != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server ownership could not be verified")
		return
	}
	activeProfileID, activeCount, targetFound := "", 0, false
	targetReady := false
	for _, profile := range profiles {
		if profile.Active {
			activeProfileID = profile.ProfileID
			activeCount++
		}
		if profile.ProfileID == profileID {
			targetFound = true
			targetReady = profile.Available && profile.InstallState == "ready"
		}
	}
	if activeCount != 1 || !hearthside.ValidateMinecraftServerProfileID(activeProfileID) || !targetFound || !targetReady {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server ownership could not be verified")
		return
	}
	placements, ok := s.repo.(minecraftPlacementReader)
	if !ok || placements == nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server ownership could not be verified")
		return
	}
	activePlacement, activeErr := placements.GetMinecraftPlacement(r.Context(), session.Subject, activeProfileID)
	targetPlacement, targetErr := placements.GetMinecraftPlacement(r.Context(), session.Subject, profileID)
	if errors.Is(activeErr, store.ErrMinecraftPlacementNotFound) || errors.Is(targetErr, store.ErrMinecraftPlacementNotFound) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusConflict, "minecraft_placement_uninitialized", "Both the selected and target profiles need trusted local placement records before switching")
		return
	}
	if activeErr != nil || targetErr != nil || minecraftremote.ValidatePlacement(activePlacement) != nil ||
		minecraftremote.ValidatePlacement(targetPlacement) != nil || activePlacement.ProfileID != activeProfileID ||
		targetPlacement.ProfileID != profileID {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server ownership could not be verified")
		return
	}
	activeStable := (activePlacement.ActiveLocation == minecraftremote.LocationLocal || activePlacement.ActiveLocation == minecraftremote.LocationRemote) &&
		activePlacement.Phase == minecraftremote.PhaseIdle && activePlacement.PendingLocation == "" &&
		activePlacement.RuntimeState != minecraftremote.RuntimeUnknown
	targetStableLocal := targetPlacement.ActiveLocation == minecraftremote.LocationLocal && targetPlacement.Phase == minecraftremote.PhaseIdle &&
		targetPlacement.PendingLocation == "" && targetPlacement.RuntimeState == minecraftremote.RuntimeStopped
	if !activeStable || !targetStableLocal {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusConflict, "minecraft_server_not_locally_owned", "Profile switching requires a stable current placement and a stopped local target profile")
		return
	}
	if !s.requireFreshStoppedMinecraftStatus(w, r.Context()) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select.request", profileID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft profile selection could not be recorded")
		return
	}
	caller, ok := s.host.(minecraftBackupHostCaller)
	if !ok || caller == nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_profile_selection_unavailable", "Minecraft profile selection is unavailable")
		return
	}
	requestID, err := randomMinecraftRequestID()
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusInternalServerError, "minecraft_profile_selection_failed", "Minecraft profile selection failed")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 32*time.Minute)
	defer cancel()
	response, err := caller.CallMinecraft(ctx, hostrpc.SelectMinecraftProfile, profileID, input.ConfirmProfileID, requestID)
	if err != nil || !response.OK {
		_ = s.recordAPIAction(ctx, r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusBadGateway, "minecraft_profile_selection_failed", "Minecraft server profile was not selected")
		return
	}
	selected, err := hearthside.DecodeMinecraftProfileSelection(response.Output, profileID)
	if err != nil {
		_ = s.recordAPIAction(ctx, r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusBadGateway, "minecraft_profile_selection_failed", "Minecraft selection response was invalid")
		return
	}
	if !s.requireFreshStoppedMinecraftStatus(w, ctx) {
		_ = s.recordAPIAction(ctx, r, session, device, "minecraft.server-profile.select", profileID, "failure")
		return
	}
	// The selected-profile response confirms Hearthside's active profile. Bind
	// the local start gate to that exact profile before reporting success. If
	// this write fails, the old gate/profile mismatch safely blocks local starts;
	// repeating this request repairs the gate without moving any data.
	if err := s.callMinecraftPlacementGate(ctx, hostrpc.WriteMinecraftPlacementGate,
		hostrpc.MinecraftPlacementGateProjection(targetPlacement)); err != nil {
		_ = s.recordAPIAction(ctx, r, session, device, "minecraft.server-profile.select", profileID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_gate_unavailable", "The selected profile's local start gate could not be synchronized; retry profile selection after checking server status")
		return
	}
	if err := s.recordAPIAction(ctx, r, session, device, "minecraft.server-profile.select", profileID, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Profile was selected but the result audit could not be recorded")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"moduleId": "minecraft", "selectedProfile": selected,
		"completed": true, "completedAt": time.Now().UTC()})
}

func (s *Server) restoreMinecraftBackup(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	backupID := r.PathValue("backupID")
	if !hearthside.ValidateMinecraftBackupID(backupID) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.backup.restore", "invalid-backup-id", "failure")
		writeError(w, http.StatusNotFound, "minecraft_backup_not_found", "Minecraft backup was not found")
		return
	}
	var input restoreMinecraftBackupRequest
	if err := decodeJSONBody(w, r, &input); err != nil || input.ConfirmBackupID != backupID {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.backup.restore", backupID, "failure")
		writeError(w, http.StatusBadRequest, "minecraft_restore_confirmation_required", "Confirm the exact selected backup ID")
		return
	}
	if _, ok := s.requireActiveLocalMinecraftPlacement(w, r, session.Subject); !ok {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.backup.restore", backupID, "failure")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.backup.restore.request", backupID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft restore could not be recorded")
		return
	}
	caller, ok := s.host.(minecraftBackupHostCaller)
	if !ok || caller == nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.backup.restore", backupID, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_restore_unavailable", "Minecraft backup restore is unavailable")
		return
	}
	requestID, err := randomMinecraftRequestID()
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.backup.restore", backupID, "failure")
		writeError(w, http.StatusInternalServerError, "minecraft_restore_failed", "Minecraft backup restore failed")
		return
	}
	// Once the audited request is accepted, finish the bounded restore even if the browser disconnects.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 32*time.Minute)
	defer cancel()
	response, err := caller.CallMinecraft(ctx, hostrpc.RestoreMinecraftBackup, backupID, input.ConfirmBackupID, requestID)
	if err != nil || !response.OK {
		_ = s.recordAPIAction(ctx, r, session, device, "minecraft.backup.restore", backupID, "failure")
		writeError(w, http.StatusBadGateway, "minecraft_restore_failed", "Minecraft backup restore did not complete")
		return
	}
	result, err := hearthside.DecodeMinecraftRestoreResult(response.Output)
	if err != nil {
		_ = s.recordAPIAction(ctx, r, session, device, "minecraft.backup.restore", backupID, "failure")
		writeError(w, http.StatusBadGateway, "minecraft_restore_failed", "Minecraft restore response was invalid")
		return
	}
	if err := s.recordAPIAction(ctx, r, session, device, "minecraft.backup.restore", backupID, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Minecraft restore completed but could not be fully audited")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"moduleId": "minecraft", "backupId": backupID, "completed": true, "completedAt": time.Now().UTC(),
		"privateTunnelTokensExcluded": result.PrivateTunnelTokensExcluded,
	})
}

func randomMinecraftRequestID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", errors.New("generate Minecraft request ID")
	}
	return hex.EncodeToString(value[:]), nil
}
