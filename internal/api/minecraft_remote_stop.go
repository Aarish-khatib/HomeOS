package api

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"net/http"
	"sort"
	"time"

	"homeos/internal/auth"
	"homeos/internal/hostrpc"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftRemoteStopBeginRepository interface {
	GetMinecraftPlacement(context.Context, string, string) (minecraftremote.Placement, error)
	BeginMinecraftRemoteStop(context.Context, store.MinecraftRemoteStopBeginRequest, time.Time) (store.MinecraftRemoteStopBeginResult, error)
}

type minecraftRemoteStopCompletionRepository interface {
	CompleteMinecraftRemoteStop(context.Context, store.MinecraftRemoteStopCompletionRequest, time.Time) (store.MinecraftRemoteStopCompletionResult, error)
}

type minecraftRemoteStopPlacementSyncRepository interface {
	GetMinecraftPlacement(context.Context, string, string) (minecraftremote.Placement, error)
	ListMinecraftPlacementJobs(context.Context, string, string, int) ([]store.MinecraftPlacementJob, error)
}

type minecraftRemoteStopRequest struct {
	TargetID         string `json:"targetId"`
	ExpectedRevision uint64 `json:"expectedRevision"`
	ExpectedEpoch    uint64 `json:"expectedEpoch"`
	Confirm          bool   `json:"confirm"`
}

type minecraftRemoteStopResultRequest struct {
	LeaseID       string `json:"leaseId"`
	Code          string `json:"code"`
	RuntimeState  string `json:"runtimeState"`
	ProfileID     string `json:"profileId"`
	WorkloadEpoch uint64 `json:"workloadEpoch"`
}

type minecraftRemoteStopPlacementView struct {
	ProfileID       string                            `json:"profileId"`
	ActiveLocation  minecraftremote.PlacementLocation `json:"activeLocation"`
	TargetID        string                            `json:"targetId,omitempty"`
	TargetProfileID string                            `json:"targetProfileId,omitempty"`
	RuntimeState    minecraftremote.RuntimeState      `json:"runtimeState"`
	Phase           minecraftremote.PlacementPhase    `json:"phase"`
	Epoch           uint64                            `json:"epoch"`
	Revision        uint64                            `json:"revision"`
	JobKind         minecraftremote.PlacementJobKind  `json:"jobKind,omitempty"`
}

type minecraftRemoteStopJobView struct {
	JobID             string                           `json:"jobId"`
	RunnerID          string                           `json:"runnerId"`
	ProfileID         string                           `json:"profileId"`
	Kind              store.MinecraftRemoteJobKind     `json:"kind"`
	State             store.MinecraftRemoteJobState    `json:"state"`
	Phase             store.MinecraftRemoteJobPhase    `json:"phase"`
	Progress          int                              `json:"progress"`
	PlacementJobID    string                           `json:"placementJobId"`
	PlacementJobKind  minecraftremote.PlacementJobKind `json:"placementJobKind"`
	PlacementPhase    minecraftremote.PlacementPhase   `json:"placementPhase"`
	PlacementRevision uint64                           `json:"placementRevision"`
	WorkloadEpoch     uint64                           `json:"workloadEpoch"`
	CreatedAt         time.Time                        `json:"createdAt"`
	UpdatedAt         time.Time                        `json:"updatedAt"`
	FinishedAt        *time.Time                       `json:"finishedAt,omitempty"`
}

type minecraftRemoteStopResponse struct {
	Placement minecraftRemoteStopPlacementView `json:"placement"`
	Job       minecraftRemoteStopJobView       `json:"job"`
	Replayed  bool                             `json:"replayed"`
}

func (s *Server) minecraftPlacementSigningKeyPair() (ed25519.PrivateKey, ed25519.PublicKey, bool) {
	if s == nil {
		return nil, nil, false
	}
	s.minecraftPlacementSigningKeyMu.Lock()
	defer s.minecraftPlacementSigningKeyMu.Unlock()
	if len(s.minecraftPlacementSigningPrivateKey) != ed25519.PrivateKeySize ||
		len(s.minecraftPlacementSigningPublicKey) != ed25519.PublicKeySize {
		return nil, nil, false
	}
	privateKey := append(ed25519.PrivateKey(nil), s.minecraftPlacementSigningPrivateKey...)
	publicKey := append(ed25519.PublicKey(nil), s.minecraftPlacementSigningPublicKey...)
	if !ed25519.PublicKey(privateKey.Public().(ed25519.PublicKey)).Equal(publicKey) {
		clear(privateKey)
		clear(publicKey)
		return nil, nil, false
	}
	return privateKey, publicKey, true
}

func (s *Server) beginMinecraftRemoteStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	profileID := r.PathValue("profileID")
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "invalid_remote_stop_request", "Minecraft remote stop requests do not accept query parameters")
		return
	}
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, "invalid-profile-id")
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	requestKey, ok := idempotencyKey(r)
	if !ok {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input minecraftRemoteStopRequest
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || !minecraftRunnerAPIID.MatchString(input.TargetID) || input.TargetID == "local" ||
		input.ExpectedRevision == 0 || input.ExpectedEpoch == 0 || input.ExpectedEpoch == math.MaxUint64 || !input.Confirm {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "invalid_remote_stop_request", "A confirmed remote stop request is invalid")
		return
	}
	repository, ok := s.repo.(minecraftRemoteStopBeginRepository)
	if !ok || repository == nil {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_stop_unavailable", "Minecraft remote stop is unavailable")
		return
	}
	requestID := r.Header.Get("X-HomeOS-Request-ID")
	requestDigest := sha256.Sum256(append([]byte("homeos:minecraft-placement.remote-stop:v1\x00"), body...))
	event := store.AuditEvent{RequestID: requestID, ActorSubject: session.Subject, DeviceID: device.ID,
		Action: "minecraft.placement.remote-stop.begin", Target: profileID, Result: "success"}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.remote-stop.request", profileID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft remote stop could not be recorded")
		return
	}
	request := store.MinecraftRemoteStopBeginRequest{
		OwnerSubject: session.Subject, DeviceID: device.ID, RunnerID: input.TargetID, ProfileID: profileID,
		RequestID: requestID, RequestKey: requestKey, RequestDigest: hex.EncodeToString(requestDigest[:]),
		ExpectedRevision: input.ExpectedRevision, ExpectedEpoch: input.ExpectedEpoch, Audit: event,
	}
	now := time.Now().UTC()
	// A nil-permit call returns the original durable result on an idempotent
	// replay. New requests fail before writing because they have no verified permit.
	result, err := repository.BeginMinecraftRemoteStop(r.Context(), request, now)
	if err == nil {
		if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
			_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.remote-stop.gate-sync", profileID, "failure")
			writeMinecraftRemoteStopGateRepairRequired(w)
			return
		}
		s.writeMinecraftRemoteStopResponse(w, http.StatusOK, result)
		return
	}
	if !errors.Is(err, store.ErrMinecraftRemoteJobUnavailable) {
		s.writeMinecraftRemoteStopBeginError(w, r, session, device, profileID, err)
		return
	}
	privateKey, publicKey, keyAvailable := s.minecraftPlacementSigningKeyPair()
	if !keyAvailable {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_stop_unavailable", "Minecraft remote stop is unavailable")
		return
	}
	defer clear(privateKey)
	defer clear(publicKey)
	placement, err := repository.GetMinecraftPlacement(r.Context(), session.Subject, profileID)
	if err != nil || minecraftremote.ValidatePlacement(placement) != nil || placement.ProfileID != profileID {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "Minecraft server placement could not be verified")
		return
	}
	if placement.Revision != input.ExpectedRevision || placement.Epoch != input.ExpectedEpoch ||
		placement.ActiveLocation != minecraftremote.LocationRemote || placement.TargetID != input.TargetID ||
		placement.Phase != minecraftremote.PhaseIdle || placement.PendingLocation != "" ||
		placement.RuntimeState != minecraftremote.RuntimeRunning || placement.JobID != "" || placement.JobKind != "" {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusConflict, "minecraft_remote_stop_conflict", "Minecraft server placement changed or is not eligible for remote stop")
		return
	}
	selectedProfileID, err := s.selectedMinecraftServerProfile(r.Context())
	if err != nil {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_placement_unavailable", "The local Minecraft profile could not be verified")
		return
	}
	if selectedProfileID != profileID {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusConflict, "minecraft_remote_stop_conflict", "The selected local profile changed; refresh placement before stopping the remote server")
		return
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeMinecraftRemoteStopGateRepairRequired(w)
		return
	}
	if !s.requireFreshStoppedMinecraftStatus(w, r.Context()) {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		return
	}
	workflowID, err := minecraftremote.NewRemoteStopPermitID()
	if err != nil {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_stop_unavailable", "Minecraft remote stop is unavailable")
		return
	}
	permitID, err := minecraftremote.NewRemoteStopPermitID()
	if err != nil {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_stop_unavailable", "Minecraft remote stop is unavailable")
		return
	}
	permitNow := time.Now().UTC()
	permit, err := minecraftremote.NewRemoteStopPermit(placement.OwnerID, input.TargetID, profileID, workflowID,
		input.ExpectedEpoch+1, permitNow, permitNow.Add(minecraftremote.MaxRemoteStopPermitLifetime), permitID, publicKey)
	if err != nil {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_stop_unavailable", "Minecraft remote stop is unavailable")
		return
	}
	signature, err := minecraftremote.SignRemoteStopPermit(permit, privateKey)
	if err != nil {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_stop_unavailable", "Minecraft remote stop is unavailable")
		return
	}
	verified, err := minecraftremote.VerifyRemoteStopPermit(permit, signature, publicKey,
		minecraftremote.RemoteStopPermitExpectation{OwnerID: placement.OwnerID, TargetID: input.TargetID,
			ProfileID: profileID, JobID: workflowID, Epoch: input.ExpectedEpoch + 1}, permitNow)
	if err != nil {
		s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_stop_unavailable", "Minecraft remote stop is unavailable")
		return
	}
	request.VerifiedPermit = &verified
	result, err = repository.BeginMinecraftRemoteStop(r.Context(), request, permitNow)
	if err != nil {
		s.writeMinecraftRemoteStopBeginError(w, r, session, device, profileID, err)
		return
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.placement.remote-stop.gate-sync", profileID, "failure")
		writeMinecraftRemoteStopGateRepairRequired(w)
		return
	}
	s.writeMinecraftRemoteStopResponse(w, http.StatusAccepted, result)
}

func (s *Server) completeMinecraftRemoteStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	runnerID, jobID := r.PathValue("runnerID"), r.PathValue("jobID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" || !minecraftRemoteJobIDAPIValid(jobID) {
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_runner_job_update", "Minecraft runner stop result does not accept query parameters")
		return
	}
	var input minecraftRemoteStopResultRequest
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || !minecraftRemoteStopResultInputValid(input) {
		writeError(w, http.StatusBadRequest, "invalid_runner_job_update", "Minecraft runner stop result is invalid")
		return
	}
	request, authentication, ok := s.authenticateMinecraftRunnerControlRequest(w, r, body)
	if !ok {
		return
	}
	repository, ok := s.repo.(minecraftRemoteStopCompletionRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "runner_job_unavailable", "Minecraft runner stop result is unavailable")
		return
	}
	if remoteJobReader, readerOK := s.repo.(interface {
		GetMinecraftRemoteJob(context.Context, string, string, string) (store.MinecraftRemoteJob, error)
	}); readerOK {
		stored, readErr := remoteJobReader.GetMinecraftRemoteJob(r.Context(), authentication.OwnerSubject, input.ProfileID, jobID)
		if readErr == nil && stored.RunnerID == runnerID && stored.Kind == store.MinecraftRemoteJobStop &&
			stored.PlacementJobKind == minecraftremote.JobReturn && stored.PlacementPhase == minecraftremote.PhaseStoppingTarget {
			if stored.ProfileID != input.ProfileID {
				writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
				return
			}
			s.completeMinecraftRemoteReturnStop(w, r, request, authentication, input, stored)
			return
		}
	}
	completed, err := repository.CompleteMinecraftRemoteStop(r.Context(), store.MinecraftRemoteStopCompletionRequest{
		Proof: minecraftRunnerNodeProof(authentication.RunnerID, request), JobID: jobID, LeaseID: input.LeaseID,
		Result: store.MinecraftRemoteJobResult{Code: input.Code, RuntimeState: input.RuntimeState,
			WorkloadEpoch: input.WorkloadEpoch, ProfileID: input.ProfileID},
	}, time.Now().UTC())
	if err != nil {
		writeMinecraftRunnerControlStoreError(w, err, "runner_job_unavailable")
		return
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), authentication.OwnerSubject, input.ProfileID); err != nil {
		writeMinecraftRemoteStopGateRepairRequired(w)
		return
	}
	s.writeMinecraftRemoteStopResponse(w, http.StatusOK, store.MinecraftRemoteStopBeginResult{
		PlacementJob: completed.PlacementJob, RemoteJob: completed.RemoteJob, Replayed: completed.Replayed,
	})
}

func (s *Server) synchronizeMinecraftRemoteStopPlacementGate(ctx context.Context, ownerSubject, profileID string) error {
	repository, ok := s.repo.(minecraftRemoteStopPlacementSyncRepository)
	if !ok || repository == nil || ownerSubject == "" || !hearthside.ValidateMinecraftServerProfileID(profileID) {
		return errors.New("Minecraft placement gate synchronization is unavailable")
	}
	syncCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer cancel()
	current, err := repository.GetMinecraftPlacement(syncCtx, ownerSubject, profileID)
	if err != nil || current.ProfileID != profileID || minecraftremote.ValidatePlacement(current) != nil {
		return errors.New("durable Minecraft placement could not be verified for gate synchronization")
	}
	write := func(placement minecraftremote.Placement) error {
		if placement.ProfileID != profileID || minecraftremote.ValidatePlacement(placement) != nil {
			return errors.New("Minecraft placement snapshot is invalid")
		}
		return s.callMinecraftPlacementGate(syncCtx, hostrpc.WriteMinecraftPlacementGate,
			hostrpc.MinecraftPlacementGateProjection(placement))
	}
	if err := write(current); err == nil {
		return nil
	}
	if syncCtx.Err() != nil {
		return errors.New("Minecraft placement gate synchronization timed out")
	}
	history, err := repository.ListMinecraftPlacementJobs(syncCtx, ownerSubject, profileID, store.MaxMinecraftPlacementJobPageSize)
	if err != nil {
		return errors.New("Minecraft placement history could not be read for gate synchronization")
	}
	snapshots := make([]minecraftremote.Placement, 0, len(history))
	seenRevisions := make(map[uint64]struct{}, len(history))
	currentProjection := hostrpc.MinecraftPlacementGateProjection(current)
	currentSnapshotFound := false
	for _, job := range history {
		placement := job.ResultPlacement
		if job.ProfileID != profileID || job.ResultingRevision == 0 || job.ResultingRevision != placement.Revision ||
			placement.ProfileID != profileID || placement.Revision > current.Revision || minecraftremote.ValidatePlacement(placement) != nil {
			return errors.New("Minecraft placement history contains an invalid gate snapshot")
		}
		if _, duplicate := seenRevisions[placement.Revision]; duplicate {
			return errors.New("Minecraft placement history contains duplicate revisions")
		}
		seenRevisions[placement.Revision] = struct{}{}
		if placement.Revision == current.Revision {
			if hostrpc.MinecraftPlacementGateProjection(placement) != currentProjection {
				return errors.New("latest Minecraft placement snapshot does not match durable state")
			}
			currentSnapshotFound = true
		}
		snapshots = append(snapshots, placement)
	}
	if !currentSnapshotFound {
		return errors.New("latest Minecraft placement snapshot is missing from durable history")
	}
	sort.Slice(snapshots, func(i, j int) bool { return snapshots[i].Revision < snapshots[j].Revision })
	for index := len(snapshots) - 1; index >= 0; index-- {
		if syncCtx.Err() != nil {
			return errors.New("Minecraft placement gate synchronization timed out")
		}
		if err := write(snapshots[index]); err != nil {
			continue
		}
		lastRevision := snapshots[index].Revision
		for next := index + 1; next < len(snapshots); next++ {
			if snapshots[next].Revision != lastRevision+1 {
				return errors.New("Minecraft placement history has a gap after the gate revision")
			}
			if err := write(snapshots[next]); err != nil {
				return errors.New("Minecraft placement gate transition replay failed")
			}
			lastRevision = snapshots[next].Revision
		}
		if lastRevision != current.Revision {
			return errors.New("Minecraft placement gate replay did not reach durable state")
		}
		return nil
	}
	return errors.New("Minecraft placement gate is behind and no safe durable replay point was accepted")
}

func writeMinecraftRemoteStopGateRepairRequired(w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, "minecraft_placement_gate_repair_required",
		"Minecraft placement gate synchronization needs repair; retry the same operation")
}

func (s *Server) selectedMinecraftServerProfile(ctx context.Context) (string, error) {
	profiles, err := s.readMinecraftServerProfiles(ctx)
	if err != nil {
		return "", errors.New("local Minecraft profiles could not be read")
	}
	selectedProfileID := ""
	selectedCount := 0
	for _, profile := range profiles {
		if !profile.Active {
			continue
		}
		selectedCount++
		selectedProfileID = profile.ProfileID
	}
	if selectedCount != 1 || !hearthside.ValidateMinecraftServerProfileID(selectedProfileID) {
		return "", errors.New("exactly one valid local Minecraft profile must be selected")
	}
	return selectedProfileID, nil
}

func minecraftRemoteStopResultInputValid(input minecraftRemoteStopResultRequest) bool {
	return minecraftRemoteJobIDAPIValid(input.LeaseID) && input.Code == "stopped" && input.RuntimeState == "stopped" &&
		hearthside.ValidateMinecraftServerProfileID(input.ProfileID) && input.WorkloadEpoch > 0
}

func (s *Server) writeMinecraftRemoteStopResponse(w http.ResponseWriter, status int, result store.MinecraftRemoteStopBeginResult) {
	placement := result.PlacementJob.ResultPlacement
	job := result.RemoteJob
	writeJSON(w, status, minecraftRemoteStopResponse{
		Placement: minecraftRemoteStopPlacementView{ProfileID: placement.ProfileID, ActiveLocation: placement.ActiveLocation,
			TargetID: placement.TargetID, TargetProfileID: placement.TargetProfileID, RuntimeState: placement.RuntimeState, Phase: placement.Phase,
			Epoch: placement.Epoch, Revision: placement.Revision, JobKind: placement.JobKind},
		Job: minecraftRemoteStopJobView{JobID: job.JobID, RunnerID: job.RunnerID, ProfileID: job.ProfileID,
			Kind: job.Kind, State: job.State, Phase: job.Phase, Progress: job.Progress,
			PlacementJobID: job.PlacementJobID, PlacementJobKind: job.PlacementJobKind, PlacementPhase: job.PlacementPhase,
			PlacementRevision: job.PlacementRevision, WorkloadEpoch: job.WorkloadEpoch,
			CreatedAt: job.CreatedAt, UpdatedAt: job.UpdatedAt, FinishedAt: job.FinishedAt},
		Replayed: result.Replayed,
	})
}

func (s *Server) writeMinecraftRemoteStopBeginError(w http.ResponseWriter, r *http.Request, session auth.Session,
	device store.Device, profileID string, err error) {
	s.failMinecraftRemoteStopRequest(r.Context(), r, session, device, profileID)
	switch {
	case errors.Is(err, store.ErrMinecraftRunnerUnavailable):
		writeError(w, http.StatusNotFound, "minecraft_runner_not_found", "Minecraft runner was not found")
	case errors.Is(err, store.ErrMinecraftPlacementNotFound):
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
	case errors.Is(err, store.ErrMinecraftRemoteJobConflict), errors.Is(err, store.ErrMinecraftPlacementConflict):
		writeError(w, http.StatusConflict, "minecraft_remote_stop_conflict", "Minecraft server placement changed or is not eligible for remote stop")
	default:
		writeError(w, http.StatusServiceUnavailable, "minecraft_remote_stop_unavailable", "Minecraft remote stop is unavailable")
	}
}

func (s *Server) failMinecraftRemoteStopRequest(ctx context.Context, r *http.Request, session auth.Session, device store.Device, profileID string) {
	if profileID == "" {
		profileID = "minecraft-server-profile"
	}
	_ = s.recordAPIAction(ctx, r, session, device, "minecraft.placement.remote-stop.begin", profileID, "failure")
}
