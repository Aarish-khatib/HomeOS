package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftRemoteReconciliationRequest struct {
	TargetID         string `json:"targetId"`
	ExpectedRevision uint64 `json:"expectedRevision"`
	ExpectedEpoch    uint64 `json:"expectedEpoch"`
	PlacementJobID   string `json:"placementJobId"`
	Confirm          bool   `json:"confirm"`
}

type minecraftRemoteReconciliationEnqueueRepository interface {
	EnqueueMinecraftRemoteReconciliation(context.Context, store.MinecraftRemoteReconciliationEnqueueRequest, time.Time) (store.MinecraftRemoteReconciliationEnqueueResult, error)
}

type minecraftRemoteReconciliationCompletionRepository interface {
	CompleteMinecraftRemoteReconciliation(context.Context, store.MinecraftRemoteReconciliationCompletionRequest, time.Time) (store.MinecraftRemoteReconciliationCompletionResult, error)
}

type minecraftRemoteReconciliationLocalEvidenceReader interface {
	Read(context.Context) (hearthside.Status, error)
}

type minecraftRemoteReconciliationResponse struct {
	Placement minecraftRemoteStopPlacementView `json:"placement"`
	Job       store.MinecraftRemoteJob         `json:"job"`
	Replayed  bool                             `json:"replayed"`
}

func (s *Server) enqueueMinecraftRemoteReconciliation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	if rejectMinecraftRunnerQuery(w, r) {
		return
	}
	profileID := r.PathValue("profileID")
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	requestKey, ok := idempotencyKey(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input minecraftRemoteReconciliationRequest
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || !validMinecraftRemoteReconciliationOwnerInput(input) {
		writeError(w, http.StatusBadRequest, "invalid_minecraft_remote_reconciliation", "A confirmed status check for the current remote-stop workflow is required")
		return
	}
	repository, ok := s.repo.(minecraftRemoteReconciliationEnqueueRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_reconciliation_unavailable", "Minecraft remote reconciliation is unavailable")
		return
	}
	reader, ok := s.repo.(minecraftPlacementReader)
	if !ok || reader == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server placement could not be verified")
		return
	}
	requestID := r.Header.Get("X-HomeOS-Request-ID")
	digest := sha256.Sum256(append([]byte("homeos:minecraft-placement.remote-stop.reconcile:v1\x00"), body...))
	now := time.Now().UTC()
	audit := store.AuditEvent{RequestID: requestID, ActorSubject: session.Subject, DeviceID: device.ID,
		Action: "minecraft.placement.remote-stop.reconcile.request", Target: profileID, Result: "success"}
	// The store transaction may promote an expired stopping-target workflow.
	// First verify the exact existing root gate when this request matches the
	// durable placement; mismatched state may still be an idempotent replay after
	// the workflow has already resolved, which the store checks by key and digest.
	current, currentErr := reader.GetMinecraftPlacement(r.Context(), session.Subject, profileID)
	if currentErr != nil || current.ProfileID != profileID || minecraftremote.ValidatePlacement(current) != nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server placement could not be verified")
		return
	}
	if current.ActiveLocation == minecraftremote.LocationRemote &&
		(current.JobKind == minecraftremote.JobRemoteStop || current.Phase == minecraftremote.PhaseIdle) {
		if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
			writeMinecraftRemoteReconciliationGateRepairRequired(w)
			return
		}
	}
	result, err := repository.EnqueueMinecraftRemoteReconciliation(r.Context(), store.MinecraftRemoteReconciliationEnqueueRequest{
		OwnerSubject: session.Subject, DeviceID: device.ID, RunnerID: input.TargetID, ProfileID: profileID,
		RequestID: requestID, RequestKey: requestKey, RequestDigest: hex.EncodeToString(digest[:]),
		ExpectedRevision: input.ExpectedRevision, ExpectedEpoch: input.ExpectedEpoch, PlacementJobID: input.PlacementJobID, Audit: audit,
	}, now)
	if err != nil {
		writeMinecraftRemoteReconciliationStoreError(w, err)
		return
	}
	if result.Placement.ActiveLocation == minecraftremote.LocationRemote &&
		result.Placement.ProfileID == profileID && minecraftremote.ValidatePlacement(result.Placement) == nil {
		if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
			writeMinecraftRemoteReconciliationGateRepairRequired(w)
			return
		}
	}
	status := http.StatusAccepted
	if result.Replayed {
		status = http.StatusOK
	}
	writeMinecraftRemoteReconciliationResponse(w, status, result.RemoteJob, result.Placement, result.Replayed)
}

func (s *Server) completeMinecraftRemoteReconciliationResult(w http.ResponseWriter, r *http.Request,
	request minecraftremote.Request, authentication store.MinecraftRunnerAuthentication, job store.MinecraftRemoteJob,
	input minecraftRunnerResultInput) bool {
	runnerID, jobID := r.PathValue("runnerID"), r.PathValue("jobID")
	if !validMinecraftRemoteReconciliationResultInput(input) {
		writeError(w, http.StatusBadRequest, "invalid_runner_job_update", "Minecraft reconciliation status result is invalid")
		return true
	}
	repository, ok := s.repo.(minecraftRemoteReconciliationCompletionRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "runner_job_unavailable", "Minecraft remote reconciliation is unavailable")
		return true
	}
	var localEvidence *store.MinecraftRemoteReconciliationLocalEvidence
	if minecraftRemoteReconciliationResultDecisive(input, time.Now().UTC()) {
		reader, readerOK := s.repo.(minecraftPlacementReader)
		if readerOK && reader != nil {
			placement, err := reader.GetMinecraftPlacement(r.Context(), authentication.OwnerSubject, input.ProfileID)
			if err == nil && minecraftRemoteReconciliationPlacementMatchesResultJob(placement, job, runnerID, input) {
				if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), authentication.OwnerSubject, input.ProfileID); err == nil {
					if evidence, proofOK := s.readFreshMinecraftRemoteReconciliationLocalStoppedProof(r.Context(), input.ProfileID, time.Now().UTC()); proofOK {
						localEvidence = evidence
					}
				}
			}
		}
	}
	result, err := repository.CompleteMinecraftRemoteReconciliation(r.Context(), store.MinecraftRemoteReconciliationCompletionRequest{
		Proof: minecraftRunnerNodeProof(authentication.RunnerID, request), JobID: jobID, LeaseID: input.LeaseID,
		Result: store.MinecraftRemoteJobResult{Code: input.Code, RuntimeState: input.RuntimeState, HealthState: input.HealthState,
			WorkloadEpoch: input.WorkloadEpoch, ProfileID: input.ProfileID, ObservedAt: input.ObservedAt},
		LocalEvidence: localEvidence,
	}, time.Now().UTC())
	if err != nil {
		writeMinecraftRunnerControlStoreError(w, err, "runner_job_unavailable")
		return true
	}
	if result.Placement.ActiveLocation == minecraftremote.LocationRemote &&
		minecraftremote.ValidatePlacement(result.Placement) == nil {
		if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), authentication.OwnerSubject, result.RemoteJob.ProfileID); err != nil {
			writeMinecraftRemoteReconciliationGateRepairRequired(w)
			return true
		}
	}
	writeJSON(w, http.StatusOK, result.RemoteJob)
	return true
}

func validMinecraftRemoteReconciliationOwnerInput(input minecraftRemoteReconciliationRequest) bool {
	return minecraftRunnerAPIID.MatchString(input.TargetID) && input.TargetID != "local" && input.ExpectedRevision > 0 &&
		input.ExpectedEpoch > 0 && minecraftRemoteJobIDAPIValid(input.PlacementJobID) && input.Confirm
}

func isMinecraftRemoteReconciliationJobAPI(job store.MinecraftRemoteJob) bool {
	return job.Kind == store.MinecraftRemoteJobStatus && job.PlacementRevision > 0 && job.WorkloadEpoch > 0 &&
		minecraftRemoteJobIDAPIValid(job.PlacementJobID) && job.PlacementJobKind == minecraftremote.JobRemoteStop &&
		job.PlacementPhase == minecraftremote.PhaseUncertain
}

func validMinecraftRemoteReconciliationResultInput(input minecraftRunnerResultInput) bool {
	if !validMinecraftRemoteJobIDInput(input.LeaseID) || !hearthside.ValidateMinecraftServerProfileID(input.ProfileID) ||
		input.WorkloadEpoch == 0 || input.Platform != "" || input.SupportedJavaMajor != 0 || input.AvailableMemoryMiB != 0 ||
		input.AvailableDiskBytes != 0 || input.HearthsideVersion != "" {
		return false
	}
	if input.State == string(store.MinecraftRemoteJobSucceeded) {
		return input.Code == "ok" && input.ObservedAt.IsZero() == false &&
			(input.RuntimeState == "stopped" || input.RuntimeState == "running" || input.RuntimeState == "unknown") &&
			(input.HealthState == "ready" || input.HealthState == "unready" || input.HealthState == "unknown")
	}
	return input.State == string(store.MinecraftRemoteJobFailed) &&
		(input.Code == "unavailable" || input.Code == "preflight_failed") &&
		(input.RuntimeState == "" || input.RuntimeState == "unknown") &&
		(input.HealthState == "" || input.HealthState == "unknown")
}

func minecraftRemoteReconciliationResultDecisive(input minecraftRunnerResultInput, now time.Time) bool {
	if input.State != string(store.MinecraftRemoteJobSucceeded) || input.Code != "ok" || input.ObservedAt.IsZero() ||
		input.ObservedAt.After(now.Add(5*time.Second)) || now.Sub(input.ObservedAt) > 30*time.Second {
		return false
	}
	if input.RuntimeState == "stopped" {
		return input.HealthState != "ready"
	}
	return input.RuntimeState == "running" && input.HealthState == "ready"
}

func minecraftRemoteReconciliationRequestMatchesPlacement(placement minecraftremote.Placement, profileID string,
	input minecraftRemoteReconciliationRequest) bool {
	return minecraftremote.ValidatePlacement(placement) == nil && placement.ProfileID == profileID &&
		placement.Revision == input.ExpectedRevision && placement.Epoch == input.ExpectedEpoch &&
		placement.ActiveLocation == minecraftremote.LocationRemote && placement.PendingLocation == "" &&
		placement.TargetID == input.TargetID && placement.RuntimeState == minecraftremote.RuntimeUnknown &&
		placement.JobID == input.PlacementJobID && placement.JobKind == minecraftremote.JobRemoteStop &&
		(placement.Phase == minecraftremote.PhaseUncertain || placement.Phase == minecraftremote.PhaseStoppingTarget)
}

func minecraftRemoteReconciliationPlacementMatchesResultJob(placement minecraftremote.Placement, job store.MinecraftRemoteJob, runnerID string,
	input minecraftRunnerResultInput) bool {
	return minecraftremote.ValidatePlacement(placement) == nil && placement.ProfileID == input.ProfileID &&
		placement.ActiveLocation == minecraftremote.LocationRemote && placement.PendingLocation == "" &&
		placement.TargetID == runnerID && placement.RuntimeState == minecraftremote.RuntimeUnknown &&
		placement.Phase == minecraftremote.PhaseUncertain && placement.JobKind == minecraftremote.JobRemoteStop &&
		placement.JobID == job.PlacementJobID && placement.Revision == job.PlacementRevision &&
		placement.Epoch == input.WorkloadEpoch && placement.Epoch == job.WorkloadEpoch &&
		placement.PermitID != "" && placement.PermitExpiresAt > 0
}

func (s *Server) readFreshMinecraftRemoteReconciliationLocalStoppedProof(ctx context.Context, profileID string,
	now time.Time) (*store.MinecraftRemoteReconciliationLocalEvidence, bool) {
	selected, err := s.selectedMinecraftServerProfile(ctx)
	if err != nil || selected != profileID || s.minecraftStatus == nil {
		return nil, false
	}
	readCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	status, err := s.minecraftStatus.Read(readCtx)
	if err != nil || status.Validate() != nil || status.ObservedAt.After(now.Add(5*time.Second)) ||
		now.Sub(status.ObservedAt) > 30*time.Second || status.Service == nil ||
		!((status.State == "stopped" && status.Service.ActiveState == "inactive") ||
			(status.State == "failed" && status.Service.ActiveState == "failed")) ||
		!status.Service.CgroupVerified || status.Service.JavaProcessInUnit {
		return nil, false
	}
	return &store.MinecraftRemoteReconciliationLocalEvidence{ProfileID: profileID, RuntimeState: "stopped",
		ObservedAt: status.ObservedAt.UTC(), SystemdActiveState: status.Service.ActiveState,
		CgroupVerified: status.Service.CgroupVerified, JavaProcessInUnit: status.Service.JavaProcessInUnit}, true
}

func writeMinecraftRemoteReconciliationGateRepairRequired(w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, "placement_gate_repair_required",
		"Minecraft placement is safely fenced but its local gate needs synchronization; retry the same operation")
}

func writeMinecraftRemoteReconciliationResponse(w http.ResponseWriter, status int, job store.MinecraftRemoteJob,
	placement minecraftremote.Placement, replayed bool) {
	writeJSON(w, status, minecraftRemoteReconciliationResponse{
		Placement: minecraftRemoteStopPlacementView{ProfileID: placement.ProfileID, ActiveLocation: placement.ActiveLocation,
			TargetID: placement.TargetID, TargetProfileID: placement.TargetProfileID, RuntimeState: placement.RuntimeState, Phase: placement.Phase,
			Epoch: placement.Epoch, Revision: placement.Revision, JobKind: placement.JobKind},
		Job: job, Replayed: replayed,
	})
}

func writeMinecraftRemoteReconciliationStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrMinecraftRunnerUnavailable):
		writeError(w, http.StatusNotFound, "minecraft_runner_not_found", "Minecraft runner was not found")
	case errors.Is(err, store.ErrMinecraftPlacementNotFound):
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
	case errors.Is(err, store.ErrMinecraftRemoteJobConflict), errors.Is(err, store.ErrMinecraftPlacementConflict):
		writeError(w, http.StatusConflict, "minecraft_remote_reconciliation_conflict", "Minecraft placement changed or cannot be reconciled yet")
	case errors.Is(err, store.ErrMinecraftRemoteJobNoLease):
		writeError(w, http.StatusConflict, "runner_job_conflict", "Minecraft reconciliation status lease is no longer valid")
	case errors.Is(err, store.ErrMinecraftRunnerNonceReplay):
		writeError(w, http.StatusConflict, "runner_request_replayed", "Minecraft runner request could not be verified")
	case errors.Is(err, store.ErrMinecraftRemoteJobUnavailable):
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_reconciliation_unavailable", "Minecraft remote reconciliation is unavailable")
	default:
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_reconciliation_unavailable", "Minecraft remote reconciliation is unavailable")
	}
}
