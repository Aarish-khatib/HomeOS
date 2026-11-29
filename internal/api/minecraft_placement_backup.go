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
	"homeos/internal/hostrpc"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftPlacementBackupRepository interface {
	LookupMinecraftPlacementTransition(context.Context, store.MinecraftPlacementTransitionRequest, time.Time) (minecraftremote.Placement, store.MinecraftPlacementJob, bool, error)
	AdvanceMinecraftPlacement(context.Context, store.MinecraftPlacementTransitionRequest, time.Time) (store.MinecraftPlacementJob, bool, error)
	GetMinecraftRunner(context.Context, string, string) (store.MinecraftRunner, error)
}

type minecraftPlacementBackupHostCaller interface {
	CallMinecraftPlacementBackup(context.Context, string, string, string, uint64, string) (hostrpc.MinecraftPlacementBackupResult, error)
}

type minecraftPlacementBackupRequest struct {
	TargetID         string `json:"targetId"`
	JobID            string `json:"jobId"`
	ExpectedRevision uint64 `json:"expectedRevision"`
	ExpectedEpoch    uint64 `json:"expectedEpoch"`
	Confirmation     string `json:"confirmation"`
}

type minecraftPlacementBackupResponse struct {
	JobID     string                          `json:"jobId"`
	Action    string                          `json:"action"`
	Placement minecraftPlacementBackupView    `json:"placement"`
	Backup    minecraftPlacementBackupSummary `json:"backup"`
	Replayed  bool                            `json:"replayed"`
}

type minecraftPlacementBackupView struct {
	ProfileID      string                            `json:"profileId"`
	TargetID       string                            `json:"targetId"`
	ActiveLocation minecraftremote.PlacementLocation `json:"activeLocation"`
	RuntimeState   minecraftremote.RuntimeState      `json:"runtimeState"`
	Phase          minecraftremote.PlacementPhase    `json:"phase"`
	JobKind        minecraftremote.PlacementJobKind  `json:"jobKind"`
	PlacementJobID string                            `json:"placementJobId"`
	Revision       uint64                            `json:"revision"`
	Epoch          uint64                            `json:"epoch"`
}

type minecraftPlacementBackupSummary struct {
	BackupID  string `json:"backupId"`
	SHA256    string `json:"sha256"`
	SizeBytes uint64 `json:"sizeBytes"`
	ProfileID string `json:"profileId"`
}

// backupMinecraftPlacement verifies a local backup and records the guarded
// snapshotting -> staging-target placement transition. It intentionally does
// not initiate or stop an offload; another workflow must first establish the
// durable snapshotting phase.
func (s *Server) backupMinecraftPlacement(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	profileID := r.PathValue("profileID")
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		s.failMinecraftPlacementBackupRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "invalid_minecraft_placement_backup", "Minecraft placement backup requests do not accept query parameters")
		return
	}
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		s.failMinecraftPlacementBackupRequest(r.Context(), r, session, device, "invalid-profile-id")
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey {
		s.failMinecraftPlacementBackupRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input minecraftPlacementBackupRequest
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || !minecraftRunnerAPIID.MatchString(input.TargetID) || input.TargetID == "local" ||
		!minecraftRemoteJobIDAPIValid(input.JobID) || input.ExpectedRevision == 0 || input.ExpectedRevision == math.MaxUint64 || input.ExpectedEpoch == 0 ||
		input.Confirmation != "CREATE BACKUP FOR "+profileID {
		s.failMinecraftPlacementBackupRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "invalid_minecraft_placement_backup", "The exact profile confirmation and expected placement are required")
		return
	}
	repository, ok := s.repo.(minecraftPlacementBackupRepository)
	if !ok || repository == nil {
		s.failMinecraftPlacementBackupRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_backup_unavailable", "Minecraft placement backup is unavailable")
		return
	}
	caller, ok := s.host.(minecraftPlacementBackupHostCaller)
	if !ok || caller == nil {
		s.failMinecraftPlacementBackupRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_backup_unavailable", "Minecraft placement backup is unavailable")
		return
	}
	requestID := r.Header.Get("X-HomeOS-Request-ID")
	digest := sha256.Sum256(append([]byte("homeos:minecraft-placement.backup:v1\x00"), body...))
	request := store.MinecraftPlacementTransitionRequest{
		OwnerSubject: session.Subject, DeviceID: device.ID, ProfileID: profileID, RequestID: requestID,
		RequestKey: requestKey, RequestDigest: hex.EncodeToString(digest[:]), ExpectedRevision: input.ExpectedRevision,
		ExpectedEpoch: input.ExpectedEpoch, ExpectedJobID: input.JobID, ExpectedJobKind: minecraftremote.JobOffload,
		Action: minecraftremote.ActionBackupVerified,
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.backup.request", profileID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft placement backup request could not be recorded")
		return
	}
	completed := false
	defer func() {
		if !completed {
			s.failMinecraftPlacementBackupRequest(r.Context(), r, session, device, profileID)
		}
	}()

	// Host-side profile selection and the backup operation are serialized within
	// this API process. The durable store remains the authority for all state
	// transitions and exact idempotency replay validation.
	s.minecraftPlacementBackupMu.Lock()
	defer s.minecraftPlacementBackupMu.Unlock()

	current, savedJob, replay, err := repository.LookupMinecraftPlacementTransition(r.Context(), request, time.Now().UTC())
	if err != nil {
		s.writeMinecraftPlacementBackupStoreError(w, err)
		return
	}
	if replay {
		if !validMinecraftPlacementBackupReplay(savedJob, current, profileID, input.TargetID, input.JobID, input.ExpectedRevision, input.ExpectedEpoch) {
			writeError(w, http.StatusServiceUnavailable, "minecraft_placement_backup_unavailable", "The saved Minecraft backup transition could not be safely verified")
			return
		}
		if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
			writeMinecraftRemoteStopGateRepairRequired(w)
			return
		}
		completed = true
		s.writeMinecraftPlacementBackupResponse(w, http.StatusOK, savedJob, true)
		return
	}
	if !validMinecraftPlacementBackupCurrent(current, profileID, input.TargetID, input.JobID, input.ExpectedRevision, input.ExpectedEpoch) ||
		current.Revision != input.ExpectedRevision || current.Epoch != input.ExpectedEpoch || current.JobID != input.JobID ||
		current.TargetID != input.TargetID || current.JobKind != minecraftremote.JobOffload || current.Phase != minecraftremote.PhaseSnapshotting ||
		current.ActiveLocation != minecraftremote.LocationLocal || current.RuntimeState != minecraftremote.RuntimeStopped || current.PendingLocation != "" {
		writeError(w, http.StatusConflict, "minecraft_placement_backup_conflict", "The current placement is not ready for its local backup")
		return
	}
	runner, err := repository.GetMinecraftRunner(r.Context(), session.Subject, input.TargetID)
	if err != nil || runner.ID != input.TargetID || runner.OwnerSubject != session.Subject || runner.State != "active" {
		writeError(w, http.StatusConflict, "minecraft_placement_backup_conflict", "The selected offload target is unavailable")
		return
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
		writeMinecraftRemoteStopGateRepairRequired(w)
		return
	}
	profiles, err := s.readMinecraftServerProfiles(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_backup_unavailable", "The selected local Minecraft profile could not be verified")
		return
	}
	selected, activeCount := hearthside.MinecraftServerProfile{}, 0
	for _, profile := range profiles {
		if profile.Active {
			activeCount++
			selected = profile
		}
	}
	if activeCount != 1 || selected.ProfileID != profileID || !selected.Available || selected.InstallState != "ready" {
		writeError(w, http.StatusConflict, "minecraft_profile_not_selected", "Select the requested ready local Minecraft profile before creating its placement backup")
		return
	}
	if err := hostrpc.ValidateMinecraftPlacementBackupResult(hostrpc.MinecraftPlacementBackupResult{
		BackupID: "00000000000000000000000000000000", SHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		SizeBytes: 1, ProfileID: profileID, HearthsideBuild: "1.0.0-rc.43", Family: selected.Family, GameVersion: selected.MinecraftVersion, SoftwareVersion: selected.SoftwareVersion,
	}, profileID); err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_backup_unavailable", "The selected local Minecraft profile metadata could not be safely used")
		return
	}
	requestIDForHost, err := randomMinecraftRequestID()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_backup_unavailable", "Minecraft placement backup is unavailable")
		return
	}
	if !s.requireFreshStoppedMinecraftStatus(w, r.Context()) {
		return
	}
	backupCtx, cancel := context.WithTimeout(r.Context(), 32*time.Minute)
	backup, err := caller.CallMinecraftPlacementBackup(backupCtx, profileID, input.Confirmation, input.JobID, input.ExpectedEpoch, requestIDForHost)
	cancel()
	if err != nil || hostrpc.ValidateMinecraftPlacementBackupResult(backup, profileID) != nil || backup.Family != selected.Family ||
		backup.GameVersion != selected.MinecraftVersion || backup.SoftwareVersion != selected.SoftwareVersion {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_backup_unavailable", "The bound local Minecraft backup could not be verified")
		return
	}
	request.Evidence = minecraftremote.PlacementEvidence{
		OwnerID: current.OwnerID, ProfileID: profileID, TargetID: input.TargetID, JobID: input.JobID,
		Epoch: input.ExpectedEpoch, LocalStopped: true, BackupVerified: true,
		BackupID: backup.BackupID, BackupSHA256: backup.SHA256, BackupBytes: backup.SizeBytes,
	}
	job, replay, err := repository.AdvanceMinecraftPlacement(r.Context(), request, time.Now().UTC())
	if err != nil {
		s.writeMinecraftPlacementBackupStoreError(w, err)
		return
	}
	if !validMinecraftPlacementBackupResultJob(job, profileID, input.TargetID, input.JobID, input.ExpectedRevision, input.ExpectedEpoch, backup) {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_backup_unavailable", "The durable Minecraft placement backup result could not be verified")
		return
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(context.WithoutCancel(r.Context()), session.Subject, profileID); err != nil {
		writeMinecraftRemoteStopGateRepairRequired(w)
		return
	}
	completed = true
	s.writeMinecraftPlacementBackupResponse(w, http.StatusOK, job, replay)
}

func validMinecraftPlacementBackupCurrent(current minecraftremote.Placement, profileID, targetID, jobID string, expectedRevision, expectedEpoch uint64) bool {
	return minecraftremote.ValidatePlacement(current) == nil && current.ProfileID == profileID && current.Revision >= expectedRevision &&
		current.Epoch == expectedEpoch && current.ActiveLocation == minecraftremote.LocationLocal && current.RuntimeState == minecraftremote.RuntimeStopped &&
		current.TargetID == targetID && current.JobID == jobID && current.JobKind == minecraftremote.JobOffload
}

func validMinecraftPlacementBackupReplay(job store.MinecraftPlacementJob, current minecraftremote.Placement, profileID, targetID, jobID string,
	expectedRevision, expectedEpoch uint64) bool {
	result := job.ResultPlacement
	return job.ID != "" && job.ProfileID == profileID && job.Action == string(minecraftremote.ActionBackupVerified) && job.State == "active" &&
		job.WorkflowID == jobID && job.WorkflowKind == minecraftremote.JobOffload && job.PlacementJobID == jobID &&
		job.PlacementJobKind == minecraftremote.JobOffload && job.ResultingRevision == expectedRevision+1 &&
		job.PriorWorkloadEpoch == expectedEpoch && job.WorkloadEpoch == expectedEpoch && result.ProfileID == profileID &&
		result.TargetID == targetID && result.JobID == jobID && result.JobKind == minecraftremote.JobOffload &&
		result.ActiveLocation == minecraftremote.LocationLocal && result.RuntimeState == minecraftremote.RuntimeStopped &&
		result.Phase == minecraftremote.PhaseStagingTarget && result.Revision == job.ResultingRevision && result.Epoch == expectedEpoch &&
		minecraftRemoteJobIDAPIValid(result.BackupID) && validMinecraftPlacementBackupDigest(result.BackupSHA256) &&
		result.BackupBytes > 0 && result.BackupBytes <= uint64(minecraftremote.MaxTransferArchiveBytes) &&
		current.ProfileID == profileID && current.OwnerID == result.OwnerID && current.Revision >= result.Revision && current.Epoch >= result.Epoch &&
		minecraftremote.ValidatePlacement(current) == nil && (current.Revision != result.Revision || current == result)
}

func validMinecraftPlacementBackupResultJob(job store.MinecraftPlacementJob, profileID, targetID, jobID string,
	expectedRevision, expectedEpoch uint64, backup hostrpc.MinecraftPlacementBackupResult) bool {
	result := job.ResultPlacement
	return job.ID != "" && job.ProfileID == profileID && job.Action == string(minecraftremote.ActionBackupVerified) && job.State == "active" &&
		job.WorkflowID == jobID && job.WorkflowKind == minecraftremote.JobOffload && job.PlacementJobID == jobID &&
		job.PlacementJobKind == minecraftremote.JobOffload && job.ResultingRevision == expectedRevision+1 &&
		job.PriorWorkloadEpoch == expectedEpoch && job.WorkloadEpoch == expectedEpoch && result.ProfileID == profileID && result.TargetID == targetID &&
		result.JobID == jobID && result.JobKind == minecraftremote.JobOffload && result.ActiveLocation == minecraftremote.LocationLocal &&
		result.RuntimeState == minecraftremote.RuntimeStopped && result.Phase == minecraftremote.PhaseStagingTarget && result.Revision == job.ResultingRevision &&
		result.Epoch == expectedEpoch && result.BackupID == backup.BackupID && result.BackupSHA256 == backup.SHA256 && result.BackupBytes == backup.SizeBytes
}

func validMinecraftPlacementBackupDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func (s *Server) writeMinecraftPlacementBackupResponse(w http.ResponseWriter, status int, job store.MinecraftPlacementJob, replay bool) {
	placement := job.ResultPlacement
	writeJSON(w, status, minecraftPlacementBackupResponse{
		JobID: job.ID, Action: job.Action, Placement: minecraftPlacementBackupView{ProfileID: placement.ProfileID,
			TargetID: placement.TargetID, ActiveLocation: placement.ActiveLocation, RuntimeState: placement.RuntimeState,
			Phase: placement.Phase, JobKind: placement.JobKind, PlacementJobID: placement.JobID,
			Revision: placement.Revision, Epoch: placement.Epoch},
		Backup: minecraftPlacementBackupSummary{BackupID: placement.BackupID, SHA256: placement.BackupSHA256,
			SizeBytes: placement.BackupBytes, ProfileID: placement.ProfileID}, Replayed: replay,
	})
}

func (s *Server) writeMinecraftPlacementBackupStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrMinecraftPlacementConflict):
		writeError(w, http.StatusConflict, "minecraft_placement_backup_conflict", "The idempotency key or current placement conflicts with a previous request")
	case errors.Is(err, store.ErrMinecraftPlacementNotFound):
		writeError(w, http.StatusConflict, "minecraft_placement_uninitialized", "The household owner must initialize local ownership before creating a placement backup")
	case errors.Is(err, store.ErrMinecraftRunnerUnavailable):
		writeError(w, http.StatusConflict, "minecraft_placement_backup_conflict", "The selected offload target is unavailable")
	default:
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_backup_unavailable", "Minecraft placement backup is unavailable")
	}
}

func (s *Server) failMinecraftPlacementBackupRequest(ctx context.Context, r *http.Request, session auth.Session, device store.Device, profileID string) {
	if profileID == "" {
		profileID = "minecraft-server-profile"
	}
	_ = s.recordAPIAction(ctx, r, session, device, "minecraft.placement.backup", profileID, "failure")
}
