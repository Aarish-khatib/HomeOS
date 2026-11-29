package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftRunnerNodeRequestAuthenticator interface {
	GetMinecraftRunnerForNodeRequest(context.Context, string) (store.MinecraftRunnerAuthentication, error)
}

// authenticateMinecraftRunnerControlRequest uses the candidate's signed
// envelope only after looking up a stored public key. State-changing operations
// must pass the returned proof to a store method that consumes its nonce in the
// same transaction as the operation.
func (s *Server) authenticateMinecraftRunnerControlRequest(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
) (minecraftremote.Request, store.MinecraftRunnerAuthentication, bool) {
	runnerID := r.PathValue("runnerID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" {
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
		return minecraftremote.Request{}, store.MinecraftRunnerAuthentication{}, false
	}
	repository, ok := s.repo.(minecraftRunnerNodeRequestAuthenticator)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "runner_request_unavailable", "Minecraft runner requests are unavailable")
		return minecraftremote.Request{}, store.MinecraftRunnerAuthentication{}, false
	}
	authentication, err := repository.GetMinecraftRunnerForNodeRequest(r.Context(), runnerID)
	if err != nil || authentication.RunnerID != runnerID || len(authentication.PublicKey) != 32 {
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
		return minecraftremote.Request{}, store.MinecraftRunnerAuthentication{}, false
	}
	request, _, err := verifyMinecraftRunnerSignature(r, body, authentication.PublicKey)
	if err != nil || hasMinecraftRunnerQuery(request) {
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
		return minecraftremote.Request{}, store.MinecraftRunnerAuthentication{}, false
	}
	return request, authentication, true
}

func minecraftRunnerNodeProof(runnerID string, request minecraftremote.Request) store.MinecraftRunnerNodeProof {
	return store.MinecraftRunnerNodeProof{
		RunnerID:  runnerID,
		RequestID: request.RequestID,
		SignedAt:  time.Unix(request.Timestamp, 0).UTC(),
	}
}

type minecraftRunnerControlRepository interface {
	GetMinecraftRunner(context.Context, string, string) (store.MinecraftRunner, error)
	GetMinecraftRunnerHeartbeat(context.Context, string, string) (store.MinecraftRunnerHeartbeatStatus, error)
	EnqueueMinecraftRemoteJob(context.Context, store.MinecraftRemoteJobEnqueueRequest, time.Time) (store.MinecraftRemoteJob, bool, error)
	GetMinecraftRemoteJob(context.Context, string, string, string) (store.MinecraftRemoteJob, error)
}

type minecraftRunnerNodeControlRepository interface {
	GetMinecraftRunnerForNodeRequest(context.Context, string) (store.MinecraftRunnerAuthentication, error)
	RecordMinecraftRunnerHeartbeat(context.Context, store.MinecraftRunnerNodeProof, store.MinecraftRunnerHeartbeatUpdate, time.Time) error
	LeaseMinecraftRemoteJob(context.Context, store.MinecraftRunnerNodeProof, time.Time) (store.MinecraftRemoteJob, bool, error)
	UpdateMinecraftRemoteJob(context.Context, store.MinecraftRemoteJobUpdateRequest, time.Time) (store.MinecraftRemoteJob, error)
}

type minecraftRunnerJobEnqueueInput struct {
	ProfileID string                       `json:"profileId"`
	Kind      store.MinecraftRemoteJobKind `json:"kind"`
}

type minecraftRunnerHeartbeatInput struct {
	RunnerVersion     string    `json:"runnerVersion"`
	Platform          string    `json:"platform"`
	HearthsideVersion string    `json:"hearthsideVersion"`
	Capabilities      []string  `json:"capabilities"`
	ProfileID         string    `json:"profileId"`
	RuntimeState      string    `json:"runtimeState"`
	HealthState       string    `json:"healthState"`
	WorkloadEpoch     uint64    `json:"workloadEpoch"`
	ObservedAt        time.Time `json:"observedAt"`
}

type minecraftRunnerClaimInput struct {
	ProtocolVersion uint32 `json:"protocolVersion"`
}

type minecraftRunnerProgressInput struct {
	LeaseID  string `json:"leaseId"`
	Phase    string `json:"phase"`
	Progress int    `json:"progress"`
}

type minecraftRunnerResultInput struct {
	LeaseID            string    `json:"leaseId"`
	State              string    `json:"state"`
	Code               string    `json:"code"`
	RuntimeState       string    `json:"runtimeState,omitempty"`
	HealthState        string    `json:"healthState,omitempty"`
	WorkloadEpoch      uint64    `json:"workloadEpoch,omitempty"`
	ProfileID          string    `json:"profileId,omitempty"`
	ObservedAt         time.Time `json:"observedAt,omitempty"`
	Platform           string    `json:"platform,omitempty"`
	SupportedJavaMajor int       `json:"supportedJavaMajor,omitempty"`
	AvailableMemoryMiB uint64    `json:"availableMemoryMiB,omitempty"`
	AvailableDiskBytes uint64    `json:"availableDiskBytes,omitempty"`
	HearthsideVersion  string    `json:"hearthsideVersion,omitempty"`
}

type minecraftRunnerStatusResponse struct {
	Runner              minecraftRunnerPublic                `json:"runner"`
	Heartbeat           store.MinecraftRunnerHeartbeatStatus `json:"heartbeat"`
	HeartbeatFreshness  string                               `json:"heartbeatFreshness"`
	HeartbeatAgeSeconds *int64                               `json:"heartbeatAgeSeconds,omitempty"`
}

const (
	minecraftRunnerHeartbeatFreshnessWindow = 90 * time.Second
	minecraftRunnerNextPollSeconds          = 30
	minecraftRunnerNoJobRetrySeconds        = 5
)

func (s *Server) minecraftRunnerControlRepo() (minecraftRunnerControlRepository, bool) {
	repository, ok := s.repo.(minecraftRunnerControlRepository)
	return repository, ok
}

func (s *Server) minecraftRunnerNodeControlRepo() (minecraftRunnerNodeControlRepository, bool) {
	repository, ok := s.repo.(minecraftRunnerNodeControlRepository)
	return repository, ok
}

func rejectMinecraftRunnerQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_runner_request", "Minecraft runner requests do not accept query parameters")
		return true
	}
	return false
}

func readMinecraftRunnerEmptyBody(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_runner_request", "This Minecraft runner request does not accept a body")
		return false
	}
	return true
}

func (s *Server) getMinecraftRunnerStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, false)
	if !ok {
		return
	}
	if rejectMinecraftRunnerQuery(w, r) {
		return
	}
	runnerID := r.PathValue("runnerID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" {
		writeError(w, http.StatusNotFound, "runner_not_found", "Minecraft runner was not found")
		return
	}
	if !readMinecraftRunnerEmptyBody(w, r) {
		return
	}
	repository, ok := s.minecraftRunnerControlRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_status_unavailable", "Minecraft runner status is unavailable")
		return
	}
	runner, err := repository.GetMinecraftRunner(r.Context(), session.Subject, runnerID)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.status", runnerID, "failure")
		writeError(w, http.StatusNotFound, "runner_not_found", "Minecraft runner was not found")
		return
	}
	heartbeat, err := repository.GetMinecraftRunnerHeartbeat(r.Context(), session.Subject, runnerID)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.status", runnerID, "failure")
		writeError(w, http.StatusServiceUnavailable, "runner_status_unavailable", "Minecraft runner status is unavailable")
		return
	}
	freshness, ageSeconds, validFreshness := minecraftRunnerHeartbeatFreshness(heartbeat.LastHeartbeatAt, time.Now().UTC())
	if !validFreshness {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.status", runnerID, "failure")
		writeError(w, http.StatusServiceUnavailable, "runner_status_unavailable", "Minecraft runner status is unavailable")
		return
	}
	response := minecraftRunnerStatusResponse{Runner: publicMinecraftRunner(runner), Heartbeat: heartbeat,
		HeartbeatFreshness: freshness, HeartbeatAgeSeconds: ageSeconds}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.status", runnerID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft runner status could not be audited")
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func minecraftRunnerHeartbeatFreshness(lastHeartbeatAt *time.Time, now time.Time) (string, *int64, bool) {
	if now.IsZero() {
		return "", nil, false
	}
	if lastHeartbeatAt == nil {
		return "never", nil, true
	}
	age := now.UTC().Sub(lastHeartbeatAt.UTC())
	if age < 0 {
		return "", nil, false
	}
	ageSeconds := int64(age / time.Second)
	freshness := "stale"
	if age < minecraftRunnerHeartbeatFreshnessWindow {
		freshness = "fresh"
	}
	return freshness, &ageSeconds, true
}

func (s *Server) enqueueMinecraftRunnerJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	if rejectMinecraftRunnerQuery(w, r) {
		return
	}
	runnerID := r.PathValue("runnerID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" {
		writeError(w, http.StatusNotFound, "runner_not_found", "Minecraft runner was not found")
		return
	}
	requestKey, ok := idempotencyKey(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input minecraftRunnerJobEnqueueInput
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || !hearthside.ValidateMinecraftServerProfileID(input.ProfileID) ||
		(input.Kind != store.MinecraftRemoteJobStatus && input.Kind != store.MinecraftRemoteJobPreflight) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.job.enqueue.failure", runnerID, "failure")
		writeError(w, http.StatusBadRequest, "invalid_runner_job", "Only status and preflight checks can be queued")
		return
	}
	repository, ok := s.minecraftRunnerControlRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_job_unavailable", "Minecraft runner jobs are unavailable")
		return
	}
	requestID := r.Header.Get("X-HomeOS-Request-ID")
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.job.enqueue.request", runnerID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft runner job request could not be audited")
		return
	}
	digest := sha256.Sum256(body)
	now := time.Now().UTC()
	event := store.AuditEvent{RequestID: requestID, ActorSubject: session.Subject, DeviceID: device.ID,
		Action: "minecraft.runner.job.enqueue", Target: runnerID, Result: "success"}
	job, replay, err := repository.EnqueueMinecraftRemoteJob(r.Context(), store.MinecraftRemoteJobEnqueueRequest{
		OwnerSubject: session.Subject, DeviceID: device.ID, RunnerID: runnerID, ProfileID: input.ProfileID, Kind: input.Kind,
		RequestID: requestID, RequestKey: requestKey, RequestDigest: hex.EncodeToString(digest[:]), Audit: event,
	}, now)
	if err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.job.enqueue.failure", runnerID, "failure")
		switch {
		case errors.Is(err, store.ErrMinecraftRunnerUnavailable):
			writeError(w, http.StatusNotFound, "runner_not_found", "Minecraft runner was not found")
		case errors.Is(err, store.ErrMinecraftRemoteJobConflict):
			writeError(w, http.StatusConflict, "idempotency_key_conflict", "This idempotency key conflicts with another request or current placement")
		case errors.Is(err, store.ErrMinecraftRemoteJobUnavailable):
			writeError(w, http.StatusConflict, "runner_job_unavailable", "This Minecraft runner job cannot be queued")
		default:
			writeError(w, http.StatusServiceUnavailable, "runner_job_unavailable", "Minecraft runner jobs are unavailable")
		}
		return
	}
	status := http.StatusCreated
	if replay {
		status = http.StatusOK
	}
	writeJSON(w, status, job)
}

func (s *Server) getMinecraftRunnerJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, false)
	if !ok {
		return
	}
	if rejectMinecraftRunnerQuery(w, r) {
		return
	}
	runnerID, profileID, jobID := r.PathValue("runnerID"), r.PathValue("profileID"), r.PathValue("jobID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" || !hearthside.ValidateMinecraftServerProfileID(profileID) || !minecraftRemoteJobIDAPIValid(jobID) {
		writeError(w, http.StatusNotFound, "runner_job_not_found", "Minecraft runner job was not found")
		return
	}
	if !readMinecraftRunnerEmptyBody(w, r) {
		return
	}
	repository, ok := s.minecraftRunnerControlRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_job_unavailable", "Minecraft runner jobs are unavailable")
		return
	}
	job, err := repository.GetMinecraftRemoteJob(r.Context(), session.Subject, profileID, jobID)
	if err != nil || job.RunnerID != runnerID || (job.Kind != store.MinecraftRemoteJobStatus && job.Kind != store.MinecraftRemoteJobPreflight) {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.job.read", runnerID+":"+jobID, "failure")
		writeError(w, http.StatusNotFound, "runner_job_not_found", "Minecraft runner job was not found")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.runner.job.read", runnerID+":"+jobID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft runner job status could not be audited")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func minecraftRemoteJobIDAPIValid(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (s *Server) heartbeatMinecraftRunner(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	var input minecraftRunnerHeartbeatInput
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || !validMinecraftRunnerHeartbeatInput(input) {
		writeError(w, http.StatusBadRequest, "invalid_runner_heartbeat", "Minecraft runner heartbeat is invalid")
		return
	}
	request, authentication, ok := s.authenticateMinecraftRunnerControlRequest(w, r, body)
	if !ok {
		return
	}
	repository, ok := s.minecraftRunnerNodeControlRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_heartbeat_unavailable", "Minecraft runner heartbeat is unavailable")
		return
	}
	proof := minecraftRunnerNodeProof(authentication.RunnerID, request)
	now := time.Now().UTC()
	err = repository.RecordMinecraftRunnerHeartbeat(r.Context(), proof, store.MinecraftRunnerHeartbeatUpdate{
		RunnerVersion: input.RunnerVersion, Platform: input.Platform, HearthsideVersion: input.HearthsideVersion,
		Capabilities: append([]string(nil), input.Capabilities...), ProfileID: input.ProfileID, RuntimeState: input.RuntimeState,
		HealthState: input.HealthState, WorkloadEpoch: input.WorkloadEpoch, ObservedAt: input.ObservedAt,
	}, now)
	if err != nil {
		writeMinecraftRunnerControlStoreError(w, err, "runner_heartbeat_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		AcceptedAt      time.Time `json:"acceptedAt"`
		RunnerState     string    `json:"runnerState"`
		NextPollSeconds int       `json:"nextPollSeconds"`
	}{AcceptedAt: now, RunnerState: authentication.State, NextPollSeconds: minecraftRunnerNextPollSeconds})
}

func validMinecraftRunnerHeartbeatInput(input minecraftRunnerHeartbeatInput) bool {
	if !validMinecraftRunnerVersion(input.RunnerVersion) || !validMinecraftRunnerVersion(input.HearthsideVersion) ||
		(input.Platform != "linux-amd64" && input.Platform != "linux-arm64") ||
		(input.ProfileID != "" && !hearthside.ValidateMinecraftServerProfileID(input.ProfileID)) ||
		(input.RuntimeState != "" && input.RuntimeState != "running" && input.RuntimeState != "stopped" && input.RuntimeState != "unknown") ||
		(input.HealthState != "" && input.HealthState != "ready" && input.HealthState != "unready" && input.HealthState != "unknown") ||
		input.ObservedAt.IsZero() || (len(input.Capabilities) != 2 && len(input.Capabilities) != 3) ||
		input.Capabilities[0] != "preflight" || input.Capabilities[1] != "status" ||
		(len(input.Capabilities) == 3 && input.Capabilities[2] != store.MinecraftRunnerStopCapability) {
		return false
	}
	if len(input.Capabilities) == 3 && (input.ProfileID == "" || input.RuntimeState != "running" || input.WorkloadEpoch == 0) {
		return false
	}
	return true
}

func validMinecraftRunnerVersion(value string) bool {
	if len(value) == 0 || len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || strings.ContainsRune("._+()-", char)) {
			return false
		}
	}
	return true
}

func (s *Server) claimMinecraftRunnerJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	var input minecraftRunnerClaimInput
	body, err := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if err != nil || input.ProtocolVersion != minecraftremote.ProtocolVersion {
		writeError(w, http.StatusBadRequest, "invalid_runner_claim", "Minecraft runner claim request is invalid")
		return
	}
	request, authentication, ok := s.authenticateMinecraftRunnerControlRequest(w, r, body)
	if !ok {
		return
	}
	repository, ok := s.minecraftRunnerNodeControlRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_job_unavailable", "Minecraft runner jobs are unavailable")
		return
	}
	job, found, err := repository.LeaseMinecraftRemoteJob(r.Context(), minecraftRunnerNodeProof(authentication.RunnerID, request), time.Now().UTC())
	if err != nil {
		writeMinecraftRunnerControlStoreError(w, err, "runner_job_unavailable")
		return
	}
	if !found {
		w.Header().Set("Retry-After", strconv.Itoa(minecraftRunnerNoJobRetrySeconds))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if job.Kind != store.MinecraftRemoteJobStatus && job.Kind != store.MinecraftRemoteJobPreflight &&
		!(job.Kind == store.MinecraftRemoteJobStop && job.PlacementJobKind == minecraftremote.JobRemoteStop &&
			job.PlacementPhase == minecraftremote.PhaseStoppingTarget && job.StopPermit != nil && job.StopPermitSignature != "") {
		writeError(w, http.StatusServiceUnavailable, "runner_job_unavailable", "Minecraft runner jobs are unavailable")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) progressMinecraftRunnerJob(w http.ResponseWriter, r *http.Request) {
	s.updateMinecraftRunnerJob(w, r, false)
}

func (s *Server) resultMinecraftRunnerJob(w http.ResponseWriter, r *http.Request) {
	s.updateMinecraftRunnerJob(w, r, true)
}

func (s *Server) updateMinecraftRunnerJob(w http.ResponseWriter, r *http.Request, result bool) {
	w.Header().Set("Cache-Control", "private, no-store")
	runnerID, jobID := r.PathValue("runnerID"), r.PathValue("jobID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" || !minecraftRemoteJobIDAPIValid(jobID) {
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
		return
	}
	var body []byte
	var input any
	if result {
		input = &minecraftRunnerResultInput{}
	} else {
		input = &minecraftRunnerProgressInput{}
	}
	decoded, err := readMinecraftRunnerJSON(w, r, input)
	body = decoded
	defer clear(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_runner_job_update", "Minecraft runner job update is invalid")
		return
	}
	request, authentication, ok := s.authenticateMinecraftRunnerControlRequest(w, r, body)
	if !ok {
		return
	}
	repository, ok := s.minecraftRunnerNodeControlRepo()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "runner_job_unavailable", "Minecraft runner jobs are unavailable")
		return
	}
	update := store.MinecraftRemoteJobUpdateRequest{Proof: minecraftRunnerNodeProof(authentication.RunnerID, request), JobID: jobID}
	if result {
		value := input.(*minecraftRunnerResultInput)
		if remoteJobReader, readerOK := s.repo.(interface {
			GetMinecraftRemoteJob(context.Context, string, string, string) (store.MinecraftRemoteJob, error)
		}); readerOK && hearthside.ValidateMinecraftServerProfileID(value.ProfileID) {
			stored, readErr := remoteJobReader.GetMinecraftRemoteJob(r.Context(), authentication.OwnerSubject, value.ProfileID, jobID)
			if readErr == nil && stored.RunnerID == runnerID && isMinecraftRemoteReconciliationJobAPI(stored) {
				s.completeMinecraftRemoteReconciliationResult(w, r, request, authentication, stored, *value)
				return
			}
		}
		if !validMinecraftRunnerResultInput(*value) {
			writeError(w, http.StatusBadRequest, "invalid_runner_job_update", "Minecraft runner job result is invalid")
			return
		}
		update.LeaseID = value.LeaseID
		update.State = store.MinecraftRemoteJobState(value.State)
		update.Phase = store.MinecraftRemoteJobPhaseFailed
		if update.State == store.MinecraftRemoteJobSucceeded {
			update.Phase = store.MinecraftRemoteJobPhaseCompleted
		}
		update.Progress = 100
		if update.State == store.MinecraftRemoteJobFailed {
			update.Progress = 99
		}
		update.Result = store.MinecraftRemoteJobResult{Code: value.Code, RuntimeState: value.RuntimeState,
			HealthState: value.HealthState, WorkloadEpoch: value.WorkloadEpoch, ProfileID: value.ProfileID,
			ObservedAt: value.ObservedAt, Platform: value.Platform, SupportedJavaMajor: value.SupportedJavaMajor,
			AvailableMemoryMiB: value.AvailableMemoryMiB, AvailableDiskBytes: value.AvailableDiskBytes,
			HearthsideVersion: value.HearthsideVersion}
	} else {
		value := input.(*minecraftRunnerProgressInput)
		if !validMinecraftRunnerProgressInput(*value) {
			writeError(w, http.StatusBadRequest, "invalid_runner_job_update", "Minecraft runner job progress is invalid")
			return
		}
		update.LeaseID = value.LeaseID
		update.State = store.MinecraftRemoteJobRunning
		update.Phase = store.MinecraftRemoteJobPhase(value.Phase)
		update.Progress = value.Progress
	}
	job, err := repository.UpdateMinecraftRemoteJob(r.Context(), update, time.Now().UTC())
	if err != nil {
		writeMinecraftRunnerControlStoreError(w, err, "runner_job_unavailable")
		return
	}
	if job.RunnerID != runnerID ||
		(job.Kind != store.MinecraftRemoteJobStatus && job.Kind != store.MinecraftRemoteJobPreflight &&
			!(!result && job.Kind == store.MinecraftRemoteJobStop &&
				(job.PlacementJobKind == minecraftremote.JobRemoteStop || job.PlacementJobKind == minecraftremote.JobReturn) &&
				job.PlacementPhase == minecraftremote.PhaseStoppingTarget)) {
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func validMinecraftRunnerProgressInput(input minecraftRunnerProgressInput) bool {
	return validMinecraftRemoteJobIDInput(input.LeaseID) &&
		(input.Phase == string(store.MinecraftRemoteJobPhaseChecking) || input.Phase == string(store.MinecraftRemoteJobPhaseStopping)) &&
		input.Progress >= 0 && input.Progress < 100
}

func validMinecraftRunnerResultInput(input minecraftRunnerResultInput) bool {
	if !validMinecraftRemoteJobIDInput(input.LeaseID) || (input.State != string(store.MinecraftRemoteJobSucceeded) && input.State != string(store.MinecraftRemoteJobFailed)) {
		return false
	}
	if input.ProfileID != "" && !hearthside.ValidateMinecraftServerProfileID(input.ProfileID) {
		return false
	}
	if input.Platform != "" && input.Platform != "linux-amd64" && input.Platform != "linux-arm64" {
		return false
	}
	if input.SupportedJavaMajor != 0 && input.SupportedJavaMajor != 8 && input.SupportedJavaMajor != 11 &&
		input.SupportedJavaMajor != 16 && input.SupportedJavaMajor != 17 && input.SupportedJavaMajor != 21 &&
		input.SupportedJavaMajor != 25 && input.SupportedJavaMajor != 26 {
		return false
	}
	if input.AvailableMemoryMiB > 1<<20 || input.AvailableDiskBytes > 1<<40 ||
		input.HearthsideVersion != "" && !validMinecraftRunnerVersion(input.HearthsideVersion) {
		return false
	}
	if input.State == string(store.MinecraftRemoteJobSucceeded) {
		if input.Code != "ok" || (input.RuntimeState != "" && input.RuntimeState != "running" && input.RuntimeState != "stopped" && input.RuntimeState != "unknown") ||
			(input.HealthState != "" && input.HealthState != "ready" && input.HealthState != "unready" && input.HealthState != "unknown") {
			return false
		}
		return true
	}
	return (input.Code == "unavailable" || input.Code == "preflight_failed" || input.Code == "insufficient_resources") &&
		(input.RuntimeState == "" || input.RuntimeState == "running" || input.RuntimeState == "stopped" || input.RuntimeState == "unknown") &&
		(input.HealthState == "" || input.HealthState == "ready" || input.HealthState == "unready" || input.HealthState == "unknown")
}

func validMinecraftRemoteJobIDInput(value string) bool {
	return minecraftRemoteJobIDAPIValid(value)
}

func writeMinecraftRunnerControlStoreError(w http.ResponseWriter, err error, unavailableCode string) {
	switch {
	case errors.Is(err, store.ErrMinecraftRunnerNonceReplay):
		writeError(w, http.StatusConflict, "runner_request_replayed", "Minecraft runner request could not be verified")
	case errors.Is(err, store.ErrMinecraftRunnerUnavailable):
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
	case errors.Is(err, store.ErrMinecraftRemoteJobNotFound):
		writeError(w, http.StatusNotFound, "runner_job_not_found", "Minecraft runner job was not found")
	case errors.Is(err, store.ErrMinecraftRemoteJobConflict), errors.Is(err, store.ErrMinecraftRemoteJobNoLease):
		writeError(w, http.StatusConflict, "runner_job_conflict", "Minecraft runner job update conflicts with current state")
	default:
		writeError(w, http.StatusServiceUnavailable, unavailableCode, "Minecraft runner control is unavailable")
	}
}
