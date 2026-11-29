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

const minecraftOffloadOperationTimeout = 7 * time.Minute

type minecraftPlacementOffloadRepository interface {
	LookupMinecraftPlacementTransition(context.Context, store.MinecraftPlacementTransitionRequest, time.Time) (minecraftremote.Placement, store.MinecraftPlacementJob, bool, error)
	AdvanceMinecraftPlacement(context.Context, store.MinecraftPlacementTransitionRequest, time.Time) (store.MinecraftPlacementJob, bool, error)
	GetMinecraftRunner(context.Context, string, string) (store.MinecraftRunner, error)
}

type minecraftPlacementOffloadHostCaller interface {
	CallMinecraftSourceStopGate(context.Context, hostrpc.MinecraftSourceStopGateTransition, string) error
	CallMinecraftOffloadSourceStop(context.Context, hostrpc.MinecraftOffloadSourceRequest, string) (hostrpc.MinecraftOffloadSourceStopResult, error)
}

type minecraftPlacementOffloadRequest struct {
	TargetID         string `json:"targetId"`
	ExpectedRevision uint64 `json:"expectedRevision"`
	ExpectedEpoch    uint64 `json:"expectedEpoch"`
	Confirmation     string `json:"confirmation"`
}

type minecraftPlacementOffloadView struct {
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

type minecraftPlacementOffloadResponse struct {
	JobID     string                        `json:"jobId"`
	Action    string                        `json:"action"`
	Placement minecraftPlacementOffloadView `json:"placement"`
	Replayed  bool                          `json:"replayed"`
}

// beginMinecraftPlacementOffload durably fences one selected local profile,
// stops only Hearthside's fixed service, and advances to snapshotting only
// after a second fresh cgroup-backed status observation proves it stopped.
// Archive creation is a separate, already implemented API operation.
func (s *Server) beginMinecraftPlacementOffload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	profileID := r.PathValue("profileID")
	completed := false
	defer func() {
		if !completed {
			s.failMinecraftPlacementOffloadRequest(r.Context(), r, session, device, profileID)
		}
	}()
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_offload_request", "Minecraft offload requests do not accept query parameters")
		return
	}
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	externalKey, validKey := idempotencyKey(r)
	if !validKey {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input minecraftPlacementOffloadRequest
	body, decodeErr := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if decodeErr != nil || !minecraftRunnerAPIID.MatchString(input.TargetID) || input.TargetID == "local" ||
		input.ExpectedRevision == 0 || input.ExpectedRevision == math.MaxUint64 || input.ExpectedEpoch == 0 ||
		input.Confirmation != "OFFLOAD "+profileID+" TO "+input.TargetID {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_offload_request", "The exact profile confirmation and expected placement are required")
		return
	}
	repository, ok := s.repo.(minecraftPlacementOffloadRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "Minecraft offload is unavailable")
		return
	}
	caller, ok := s.host.(minecraftPlacementOffloadHostCaller)
	if !ok || caller == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "Minecraft source control is unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.offload.request", profileID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft offload request could not be recorded")
		return
	}

	// The two durable phases share the caller's idempotency key only through a
	// one-way digest. Separate keys and digest domains prevent one action from
	// being mistaken for a replay of the other.
	keyDigest := sha256.Sum256([]byte(externalKey))
	keyHash := hex.EncodeToString(keyDigest[:])
	beginDigest := sha256.Sum256(append([]byte("homeos:minecraft-placement.offload.begin:v1\x00"), body...))
	stoppedDigest := sha256.Sum256(append([]byte("homeos:minecraft-placement.offload.source-stopped:v1\x00"), body...))
	requestID := r.Header.Get("X-HomeOS-Request-ID")
	beginRequest := store.MinecraftPlacementTransitionRequest{
		OwnerSubject: session.Subject, DeviceID: device.ID, ProfileID: profileID, RequestID: requestID,
		RequestKey: "minecraft-offload-begin-" + keyHash, RequestDigest: hex.EncodeToString(beginDigest[:]),
		ExpectedRevision: input.ExpectedRevision, ExpectedEpoch: input.ExpectedEpoch,
		Action: minecraftremote.ActionBeginOffload,
	}

	// Serializing with the placement-backup handler prevents a local backup
	// request in this API process from crossing the source-stop transition.
	s.minecraftPlacementBackupMu.Lock()
	defer s.minecraftPlacementBackupMu.Unlock()
	current, beginJob, beginReplay, err := repository.LookupMinecraftPlacementTransition(r.Context(), beginRequest, time.Now().UTC())
	if err != nil {
		s.writeMinecraftPlacementOffloadStoreError(w, err)
		return
	}
	if beginReplay {
		if !validMinecraftPlacementOffloadBeginJob(beginJob, profileID, input.TargetID, input.ExpectedRevision, input.ExpectedEpoch) {
			writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "The saved offload fence could not be safely verified")
			return
		}
	} else {
		if !validMinecraftPlacementOffloadStartingPlacement(current, profileID, input.TargetID, input.ExpectedRevision, input.ExpectedEpoch) {
			writeError(w, http.StatusConflict, "minecraft_offload_conflict", "Minecraft server placement changed or is not eligible for offload")
			return
		}
		runner, runnerErr := repository.GetMinecraftRunner(r.Context(), session.Subject, input.TargetID)
		if runnerErr != nil || runner.ID != input.TargetID || runner.OwnerSubject != session.Subject || runner.State != "active" {
			writeError(w, http.StatusConflict, "minecraft_offload_conflict", "The selected offload target is unavailable")
			return
		}
		profiles, profileErr := s.readMinecraftServerProfiles(r.Context())
		if profileErr != nil {
			writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "The selected local Minecraft profile could not be verified")
			return
		}
		selected, activeCount := selectedReadyMinecraftProfile(profiles)
		if activeCount != 1 || selected.ProfileID != profileID || !selected.Available || selected.InstallState != "ready" {
			writeError(w, http.StatusConflict, "minecraft_profile_not_selected", "Select the requested ready local Minecraft profile before offload")
			return
		}
		if !s.requireFreshRunningMinecraftStatus(w, r.Context()) {
			return
		}
		workflowID, idErr := randomMinecraftRequestID()
		if idErr != nil {
			writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "Minecraft offload is unavailable")
			return
		}
		beginRequest.Evidence = minecraftremote.PlacementEvidence{
			OwnerID: current.OwnerID, ProfileID: profileID, TargetID: input.TargetID, JobID: workflowID,
			Epoch: input.ExpectedEpoch, OwnerConfirmed: true,
		}
		beginJob, beginReplay, err = repository.AdvanceMinecraftPlacement(r.Context(), beginRequest, time.Now().UTC())
		if err != nil {
			s.writeMinecraftPlacementOffloadStoreError(w, err)
			return
		}
		if !validMinecraftPlacementOffloadBeginJob(beginJob, profileID, input.TargetID, input.ExpectedRevision, input.ExpectedEpoch) {
			writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "The durable offload fence could not be verified")
			return
		}
	}

	// From the durable begin onward, let bounded recovery finish even if the
	// caller disconnects. Any later retry is still bound to the same key/body.
	operationCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), minecraftOffloadOperationTimeout)
	defer cancel()
	workflowID := beginJob.PlacementJobID
	finalRequest := store.MinecraftPlacementTransitionRequest{
		OwnerSubject: session.Subject, DeviceID: device.ID, ProfileID: profileID, RequestID: requestID,
		RequestKey: "minecraft-source-stopped-" + keyHash, RequestDigest: hex.EncodeToString(stoppedDigest[:]),
		ExpectedRevision: beginJob.ResultingRevision, ExpectedEpoch: input.ExpectedEpoch,
		ExpectedJobID: workflowID, ExpectedJobKind: minecraftremote.JobOffload,
		Action: minecraftremote.ActionSourceStopped,
	}
	current, savedStoppedJob, finalReplay, err := repository.LookupMinecraftPlacementTransition(operationCtx, finalRequest, time.Now().UTC())
	if err != nil {
		s.writeMinecraftPlacementOffloadStoreError(w, err)
		return
	}
	if finalReplay {
		if !validMinecraftPlacementOffloadStoppedJob(savedStoppedJob, current, beginJob, profileID, input.TargetID, input.ExpectedEpoch) {
			writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "The saved stopped-source transition could not be safely verified")
			return
		}
		if err := s.synchronizeMinecraftRemoteStopPlacementGate(operationCtx, session.Subject, profileID); err != nil {
			writeMinecraftRemoteStopGateRepairRequired(w)
			return
		}
		completed = true
		s.writeMinecraftPlacementOffloadResponse(w, http.StatusOK, savedStoppedJob, true)
		return
	}
	if current != beginJob.ResultPlacement {
		writeError(w, http.StatusConflict, "minecraft_offload_conflict", "The active offload workflow changed; retry the exact request after reviewing placement")
		return
	}

	expectedGate := sourceStopExpectedGate(beginJob.ResultPlacement)
	transition := hostrpc.MinecraftSourceStopGateTransition{
		ExpectedState: expectedGate,
		NextState:     hostrpc.MinecraftPlacementGateProjection(beginJob.ResultPlacement),
	}
	gateRequestID, err := randomMinecraftRequestID()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "Minecraft source control is unavailable")
		return
	}
	if err := caller.CallMinecraftSourceStopGate(operationCtx, transition, gateRequestID); err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_gate_repair_required", "The offload fence is durable but the local gate is not confirmed; no stop will run until the gate is repaired. Retry the identical request after recovery; a persistent gate mismatch needs operator intervention")
		return
	}
	stopRequestID, err := randomMinecraftRequestID()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "Minecraft source control is unavailable")
		return
	}
	stopResult, err := caller.CallMinecraftOffloadSourceStop(operationCtx, hostrpc.MinecraftOffloadSourceRequest{
		ProfileID: profileID, TargetID: input.TargetID, JobID: workflowID, Epoch: input.ExpectedEpoch,
	}, stopRequestID)
	if err != nil || !stopResult.Stopped {
		writeError(w, http.StatusServiceUnavailable, "minecraft_source_stop_unverified", "Hearthside could not verify that the local Minecraft server stopped; retry the same request")
		return
	}
	if !s.requireFreshOffloadStoppedMinecraftStatus(w, operationCtx) {
		return
	}
	finalRequest.Evidence = minecraftremote.PlacementEvidence{
		OwnerID: beginJob.ResultPlacement.OwnerID, ProfileID: profileID, TargetID: input.TargetID,
		JobID: workflowID, Epoch: input.ExpectedEpoch, OwnerConfirmed: true, SourceStopped: true, LocalStopped: true,
	}
	stoppedJob, stoppedReplay, err := repository.AdvanceMinecraftPlacement(operationCtx, finalRequest, time.Now().UTC())
	if err != nil {
		s.writeMinecraftPlacementOffloadStoreError(w, err)
		return
	}
	if !validMinecraftPlacementOffloadStoppedJob(stoppedJob, stoppedJob.ResultPlacement, beginJob, profileID, input.TargetID, input.ExpectedEpoch) {
		writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "The durable stopped-source result could not be verified")
		return
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(operationCtx, session.Subject, profileID); err != nil {
		writeMinecraftRemoteStopGateRepairRequired(w)
		return
	}
	completed = true
	s.succeedMinecraftPlacementOffloadRequest(operationCtx, r, session, device, profileID)
	s.writeMinecraftPlacementOffloadResponse(w, http.StatusOK, stoppedJob, beginReplay || stoppedReplay)
}

func validMinecraftPlacementOffloadStartingPlacement(placement minecraftremote.Placement, profileID, targetID string,
	expectedRevision, expectedEpoch uint64) bool {
	return minecraftremote.ValidatePlacement(placement) == nil && placement.ProfileID == profileID && placement.OwnerID != "" &&
		placement.Revision == expectedRevision && placement.Epoch == expectedEpoch &&
		placement.ActiveLocation == minecraftremote.LocationLocal && placement.PendingLocation == "" && placement.TargetID == "" &&
		placement.RuntimeState == minecraftremote.RuntimeRunning && placement.Phase == minecraftremote.PhaseIdle &&
		placement.JobID == "" && placement.JobKind == "" && placement.PermitID == "" && placement.PermitExpiresAt == 0 &&
		placement.BackupID == "" && placement.BackupSHA256 == "" && placement.BackupBytes == 0 && targetID != "local"
}

func validMinecraftPlacementOffloadBeginJob(job store.MinecraftPlacementJob, profileID, targetID string,
	expectedRevision, expectedEpoch uint64) bool {
	placement := job.ResultPlacement
	return minecraftRemoteJobIDAPIValid(job.ID) && job.ProfileID == profileID && job.Action == string(minecraftremote.ActionBeginOffload) &&
		job.State == "active" && job.WorkflowID != "" && job.WorkflowKind == minecraftremote.JobOffload &&
		job.PlacementJobID == job.WorkflowID && job.PlacementJobKind == minecraftremote.JobOffload &&
		job.ResultingRevision == expectedRevision+1 && job.PriorWorkloadEpoch == expectedEpoch && job.WorkloadEpoch == expectedEpoch &&
		placement.OwnerID != "" && placement.ProfileID == profileID && minecraftremote.ValidatePlacement(placement) == nil &&
		placement.TargetID == targetID && placement.JobID == job.WorkflowID && placement.JobKind == minecraftremote.JobOffload &&
		placement.ActiveLocation == minecraftremote.LocationLocal && placement.PendingLocation == "" &&
		placement.RuntimeState == minecraftremote.RuntimeUnknown && placement.Phase == minecraftremote.PhaseStoppingSource &&
		placement.Revision == job.ResultingRevision && placement.Epoch == expectedEpoch &&
		placement.PermitID == "" && placement.PermitExpiresAt == 0 && placement.BackupID == "" &&
		placement.BackupSHA256 == "" && placement.BackupBytes == 0
}

func validMinecraftPlacementOffloadStoppedJob(job store.MinecraftPlacementJob, current minecraftremote.Placement,
	beginJob store.MinecraftPlacementJob, profileID, targetID string, expectedEpoch uint64) bool {
	result := job.ResultPlacement
	workflowID := beginJob.PlacementJobID
	return minecraftRemoteJobIDAPIValid(job.ID) && job.ProfileID == profileID && job.Action == string(minecraftremote.ActionSourceStopped) &&
		job.State == "active" && job.WorkflowID == workflowID && job.WorkflowKind == minecraftremote.JobOffload &&
		job.PlacementJobID == workflowID && job.PlacementJobKind == minecraftremote.JobOffload &&
		job.ResultingRevision == beginJob.ResultingRevision+1 && job.PriorWorkloadEpoch == expectedEpoch && job.WorkloadEpoch == expectedEpoch &&
		result.OwnerID == beginJob.ResultPlacement.OwnerID && result.ProfileID == profileID && minecraftremote.ValidatePlacement(result) == nil &&
		result.TargetID == targetID && result.JobID == workflowID && result.JobKind == minecraftremote.JobOffload &&
		result.ActiveLocation == minecraftremote.LocationLocal && result.PendingLocation == "" &&
		result.RuntimeState == minecraftremote.RuntimeStopped && result.Phase == minecraftremote.PhaseSnapshotting &&
		result.Revision == job.ResultingRevision && result.Epoch == expectedEpoch && result.BackupID == "" &&
		result.BackupSHA256 == "" && result.BackupBytes == 0 &&
		current.OwnerID == result.OwnerID && current.ProfileID == profileID && current.Revision >= result.Revision &&
		current.Epoch >= result.Epoch && minecraftremote.ValidatePlacement(current) == nil &&
		(current.Revision != result.Revision || current == result)
}

func sourceStopExpectedGate(stopping minecraftremote.Placement) hostrpc.MinecraftPlacementGateState {
	state := hostrpc.MinecraftPlacementGateProjection(stopping)
	state.TargetID = ""
	state.RuntimeState = minecraftremote.RuntimeRunning
	state.Phase = minecraftremote.PhaseIdle
	state.Revision--
	state.JobKind = ""
	state.JobID = ""
	return state
}

func selectedReadyMinecraftProfile(profiles []hearthside.MinecraftServerProfile) (hearthside.MinecraftServerProfile, int) {
	selected := hearthside.MinecraftServerProfile{}
	activeCount := 0
	for _, profile := range profiles {
		if profile.Active {
			activeCount++
			selected = profile
		}
	}
	return selected, activeCount
}

func (s *Server) readFreshOffloadMinecraftStatus(ctx context.Context) (hearthside.Status, error) {
	if s.minecraftStatus == nil {
		return hearthside.Status{}, errors.New("Hearthside status reader is unavailable")
	}
	readCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	status, err := s.minecraftStatus.Read(readCtx)
	if err != nil || status.Validate() != nil {
		return hearthside.Status{}, errors.New("Hearthside status could not be verified")
	}
	now := time.Now().UTC()
	if status.ObservedAt.After(now.Add(5*time.Second)) || now.Sub(status.ObservedAt) > 30*time.Second {
		return hearthside.Status{}, errors.New("Hearthside status is stale")
	}
	return status, nil
}

func (s *Server) requireFreshRunningMinecraftStatus(w http.ResponseWriter, ctx context.Context) bool {
	status, err := s.readFreshOffloadMinecraftStatus(ctx)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "The local Minecraft runtime state could not be verified")
		return false
	}
	if status.State != "running" || status.Service == nil || status.Service.ActiveState != "active" || !status.Service.CgroupVerified || !status.Service.JavaProcessInUnit {
		writeError(w, http.StatusConflict, "minecraft_server_must_be_running", "The selected local Minecraft server must be running before offload")
		return false
	}
	return true
}

func (s *Server) requireFreshOffloadStoppedMinecraftStatus(w http.ResponseWriter, ctx context.Context) bool {
	status, err := s.readFreshOffloadMinecraftStatus(ctx)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_source_stop_unverified", "The local Minecraft runtime state could not be verified after stop")
		return false
	}
	if status.State != "stopped" || status.Service == nil || status.Service.ActiveState != "inactive" || !status.Service.CgroupVerified || status.Service.JavaProcessInUnit {
		writeError(w, http.StatusServiceUnavailable, "minecraft_source_stop_unverified", "Hearthside has not proved that the local Minecraft server stopped")
		return false
	}
	return true
}

func (s *Server) writeMinecraftPlacementOffloadResponse(w http.ResponseWriter, status int, job store.MinecraftPlacementJob, replayed bool) {
	placement := job.ResultPlacement
	writeJSON(w, status, minecraftPlacementOffloadResponse{
		JobID: job.ID, Action: job.Action,
		Placement: minecraftPlacementOffloadView{ProfileID: placement.ProfileID, TargetID: placement.TargetID,
			ActiveLocation: placement.ActiveLocation, RuntimeState: placement.RuntimeState, Phase: placement.Phase,
			JobKind: placement.JobKind, PlacementJobID: placement.JobID, Revision: placement.Revision, Epoch: placement.Epoch},
		Replayed: replayed,
	})
}

func (s *Server) writeMinecraftPlacementOffloadStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrMinecraftPlacementConflict), errors.Is(err, store.ErrMinecraftRunnerUnavailable):
		writeError(w, http.StatusConflict, "minecraft_offload_conflict", "The idempotency key or current placement conflicts with the offload request")
	case errors.Is(err, store.ErrMinecraftPlacementNotFound):
		writeError(w, http.StatusConflict, "minecraft_placement_uninitialized", "Initialize local ownership before offloading this Minecraft profile")
	default:
		writeError(w, http.StatusServiceUnavailable, "minecraft_offload_unavailable", "Minecraft offload is unavailable")
	}
}

func (s *Server) failMinecraftPlacementOffloadRequest(ctx context.Context, r *http.Request, session auth.Session, device store.Device, profileID string) {
	if profileID == "" {
		profileID = "minecraft-server-profile"
	}
	_ = s.recordAPIAction(ctx, r, session, device, "minecraft.placement.offload", profileID, "failure")
}

func (s *Server) succeedMinecraftPlacementOffloadRequest(ctx context.Context, r *http.Request, session auth.Session, device store.Device, profileID string) {
	_ = s.recordAPIAction(ctx, r, session, device, "minecraft.placement.offload", profileID, "success")
}
