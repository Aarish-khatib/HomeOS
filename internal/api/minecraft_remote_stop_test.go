package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type apiMinecraftRemoteStopRepository struct {
	Repository
	placement                    remote.Placement
	beginCalls                   int
	beginResult                  store.MinecraftRemoteStopBeginResult
	beginFailure                 error
	beginOverride                func(store.MinecraftRemoteStopBeginRequest) (store.MinecraftRemoteStopBeginResult, error)
	beginRequest                 []store.MinecraftRemoteStopBeginRequest
	returnBeginCalls             int
	returnBeginResult            store.MinecraftRemoteStopBeginResult
	returnBeginRequests          []store.MinecraftRemoteReturnBeginRequest
	returnCompletion             func(store.MinecraftRemoteStopCompletionRequest) (store.MinecraftRemoteStopCompletionResult, error)
	placementJobs                []store.MinecraftPlacementJob
	runnerAuth                   store.MinecraftRunnerAuthentication
	completion                   func(store.MinecraftRemoteStopCompletionRequest) (store.MinecraftRemoteStopCompletionResult, error)
	reconciliationJob            store.MinecraftRemoteJob
	reconciliationEnqueue        func(store.MinecraftRemoteReconciliationEnqueueRequest) (store.MinecraftRemoteReconciliationEnqueueResult, error)
	reconciliationComplete       func(store.MinecraftRemoteReconciliationCompletionRequest) (store.MinecraftRemoteReconciliationCompletionResult, error)
	reconciliationEnqueueCalls   int
	reconciliationRequests       []store.MinecraftRemoteReconciliationEnqueueRequest
	reconciliationResultRequests []store.MinecraftRemoteReconciliationCompletionRequest
	gateHost                     *apiMinecraftRemoteStopGateHost
}

func (r *apiMinecraftRemoteStopRepository) GetMinecraftPlacement(_ context.Context, ownerSubject, profileID string) (remote.Placement, error) {
	if ownerSubject != "user-1" || profileID != r.placement.ProfileID || r.placement.ProfileID == "" {
		return remote.Placement{}, store.ErrMinecraftPlacementNotFound
	}
	return r.placement, nil
}

func (r *apiMinecraftRemoteStopRepository) ListMinecraftPlacementJobs(_ context.Context, ownerSubject, profileID string, limit int) ([]store.MinecraftPlacementJob, error) {
	if ownerSubject != "user-1" || profileID != r.placement.ProfileID || limit < 1 {
		return nil, store.ErrMinecraftPlacementNotFound
	}
	jobs := append([]store.MinecraftPlacementJob(nil), r.placementJobs...)
	for left, right := 0, len(jobs)-1; left < right; left, right = left+1, right-1 {
		jobs[left], jobs[right] = jobs[right], jobs[left]
	}
	if len(jobs) > limit {
		jobs = jobs[:limit]
	}
	return jobs, nil
}

func (r *apiMinecraftRemoteStopRepository) BeginMinecraftRemoteStop(_ context.Context, request store.MinecraftRemoteStopBeginRequest, _ time.Time) (store.MinecraftRemoteStopBeginResult, error) {
	r.beginCalls++
	r.beginRequest = append(r.beginRequest, request)
	if r.beginOverride != nil {
		return r.beginOverride(request)
	}
	if r.beginFailure != nil {
		return store.MinecraftRemoteStopBeginResult{}, r.beginFailure
	}
	if r.beginResult.RemoteJob.JobID != "" && request.VerifiedPermit == nil {
		if request.RequestKey == r.beginRequest[0].RequestKey && request.RequestDigest == r.beginRequest[0].RequestDigest {
			replayed := r.beginResult
			replayed.Replayed = true
			return replayed, nil
		}
		return store.MinecraftRemoteStopBeginResult{}, store.ErrMinecraftRemoteJobConflict
	}
	if request.VerifiedPermit == nil {
		return store.MinecraftRemoteStopBeginResult{}, store.ErrMinecraftRemoteJobUnavailable
	}
	if r.beginResult.RemoteJob.JobID != "" {
		return store.MinecraftRemoteStopBeginResult{}, store.ErrMinecraftRemoteJobConflict
	}
	result, err := apiMinecraftRemoteStopBeginResult(request)
	if err != nil {
		return store.MinecraftRemoteStopBeginResult{}, err
	}
	r.beginResult = result
	r.placement = result.PlacementJob.ResultPlacement
	r.placementJobs = append(r.placementJobs, result.PlacementJob)
	return result, nil
}

func (r *apiMinecraftRemoteStopRepository) BeginMinecraftRemoteReturn(_ context.Context,
	request store.MinecraftRemoteReturnBeginRequest, _ time.Time) (store.MinecraftRemoteStopBeginResult, error) {
	r.returnBeginCalls++
	r.returnBeginRequests = append(r.returnBeginRequests, request)
	if r.returnBeginResult.RemoteJob.JobID != "" {
		original := r.returnBeginRequests[0]
		if request.RequestKey == original.RequestKey && request.RequestDigest == original.RequestDigest {
			replayed := r.returnBeginResult
			replayed.Replayed = true
			return replayed, nil
		}
		return store.MinecraftRemoteStopBeginResult{}, store.ErrMinecraftRemoteJobConflict
	}
	if request.VerifiedPermit == nil {
		return store.MinecraftRemoteStopBeginResult{}, store.ErrMinecraftRemoteJobUnavailable
	}
	result, err := apiMinecraftRemoteReturnBeginResult(r.placement, request)
	if err != nil {
		return store.MinecraftRemoteStopBeginResult{}, err
	}
	r.returnBeginResult = result
	r.placement = result.PlacementJob.ResultPlacement
	r.placementJobs = append(r.placementJobs, result.PlacementJob)
	return result, nil
}

func (r *apiMinecraftRemoteStopRepository) GetMinecraftRunnerForNodeRequest(_ context.Context, runnerID string) (store.MinecraftRunnerAuthentication, error) {
	if r.runnerAuth.RunnerID != runnerID {
		return store.MinecraftRunnerAuthentication{}, store.ErrMinecraftRunnerUnavailable
	}
	return r.runnerAuth, nil
}

func (r *apiMinecraftRemoteStopRepository) CompleteMinecraftRemoteStop(_ context.Context, request store.MinecraftRemoteStopCompletionRequest, _ time.Time) (store.MinecraftRemoteStopCompletionResult, error) {
	if r.completion == nil {
		return store.MinecraftRemoteStopCompletionResult{}, errors.New("injected stop result store failure")
	}
	result, err := r.completion(request)
	if err == nil && !result.Replayed {
		r.placement = result.PlacementJob.ResultPlacement
		r.placementJobs = append(r.placementJobs, result.PlacementJob)
	}
	return result, err
}

func (r *apiMinecraftRemoteStopRepository) CompleteMinecraftRemoteReturnStop(_ context.Context,
	request store.MinecraftRemoteStopCompletionRequest, _ time.Time) (store.MinecraftRemoteStopCompletionResult, error) {
	if r.returnCompletion == nil {
		return store.MinecraftRemoteStopCompletionResult{}, errors.New("injected return stop result store failure")
	}
	result, err := r.returnCompletion(request)
	if err == nil && !result.Replayed {
		r.placement = result.PlacementJob.ResultPlacement
		r.placementJobs = append(r.placementJobs, result.PlacementJob)
		r.returnBeginResult.RemoteJob = result.RemoteJob
	}
	return result, err
}

type apiMinecraftRemoteStopGateHost struct {
	state         hostrpc.MinecraftPlacementGateState
	writes        []hostrpc.MinecraftPlacementGateState
	accepted      []uint64
	failAll       bool
	failNext      int
	failRevision  map[uint64]int
	profileOutput []byte
	profileCalls  int
}

func (h *apiMinecraftRemoteStopGateHost) Call(context.Context, hostrpc.Operation, *manifest.Manifest, string) (hostrpc.Response, error) {
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true}, nil
}

func (h *apiMinecraftRemoteStopGateHost) CallMinecraft(_ context.Context, operation hostrpc.Operation, _, _, requestID string) (hostrpc.Response, error) {
	h.profileCalls++
	if operation != hostrpc.ListMinecraftProfiles {
		return hostrpc.Response{}, errors.New("unexpected Hearthside operation")
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true, Output: h.profileOutput}, nil
}

func (h *apiMinecraftRemoteStopGateHost) CallMinecraftPlacementGate(_ context.Context, operation hostrpc.Operation,
	state hostrpc.MinecraftPlacementGateState, requestID string) (hostrpc.Response, error) {
	h.writes = append(h.writes, state)
	if operation != hostrpc.WriteMinecraftPlacementGate || h.failAll {
		return hostrpc.Response{}, errors.New("injected placement gate failure")
	}
	if h.failNext > 0 {
		h.failNext--
		return hostrpc.Response{}, errors.New("injected transient placement gate failure")
	}
	if h.failRevision[state.Revision] > 0 {
		h.failRevision[state.Revision]--
		return hostrpc.Response{}, errors.New("injected revision-specific placement gate failure")
	}
	if h.state.ProfileID != state.ProfileID {
		return hostrpc.Response{}, errors.New("placement gate profile mismatch")
	}
	if state.Revision == h.state.Revision {
		if state != h.state {
			return hostrpc.Response{}, errors.New("placement gate same-revision state mismatch")
		}
		h.accepted = append(h.accepted, state.Revision)
		return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true}, nil
	}
	if state.Revision != h.state.Revision+1 {
		return hostrpc.Response{}, errors.New("placement gate revision gap")
	}
	h.state = state
	h.accepted = append(h.accepted, state.Revision)
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true}, nil
}

func apiMinecraftRemoteStopBeginResult(request store.MinecraftRemoteStopBeginRequest) (store.MinecraftRemoteStopBeginResult, error) {
	if request.VerifiedPermit == nil {
		return store.MinecraftRemoteStopBeginResult{}, errors.New("verified permit is required")
	}
	permit := request.VerifiedPermit.Permit()
	placement, err := remote.AdvancePlacement(apiRemoteRunningPlacement(request.ProfileID, request.RunnerID, request.ExpectedRevision, request.VerifiedPermit), remote.ActionBeginRemoteStop, remote.PlacementEvidence{
		OwnerID: request.VerifiedPermit.Permit().OwnerID, ProfileID: request.ProfileID, TargetID: request.RunnerID,
		Epoch: request.ExpectedEpoch, JobID: permit.JobID, OwnerConfirmed: true, LocalStopped: true,
		StopPermit: request.VerifiedPermit, Now: time.Unix(permit.IssuedAtUnix, 0).UTC(),
	})
	if err != nil {
		return store.MinecraftRemoteStopBeginResult{}, err
	}
	now := time.Unix(permit.IssuedAtUnix, 0).UTC()
	remoteJob := store.MinecraftRemoteJob{
		JobID: strings.Repeat("1", 32), RunnerID: request.RunnerID, ProfileID: request.ProfileID,
		Kind: store.MinecraftRemoteJobStop, State: store.MinecraftRemoteJobQueued,
		Phase: store.MinecraftRemoteJobPhaseQueued, Progress: 0, PlacementRevision: placement.Revision,
		WorkloadEpoch: placement.Epoch, PlacementJobID: permit.JobID, PlacementJobKind: remote.JobRemoteStop,
		PlacementPhase: remote.PhaseStoppingTarget, StopPermit: &permit, StopPermitSignature: request.VerifiedPermit.Signature(),
		CreatedAt: now, UpdatedAt: now,
	}
	placementJob := store.MinecraftPlacementJob{
		ID: strings.Repeat("2", 32), ProfileID: request.ProfileID, RequestID: request.RequestID,
		Action: string(remote.ActionBeginRemoteStop), State: "active", WorkflowID: permit.JobID,
		WorkflowKind: remote.JobRemoteStop, PlacementJobID: permit.JobID, PlacementJobKind: remote.JobRemoteStop,
		PriorWorkloadEpoch: request.ExpectedEpoch, WorkloadEpoch: placement.Epoch, ResultingRevision: placement.Revision,
		ResultPlacement: placement, CreatedAt: now, UpdatedAt: now,
	}
	return store.MinecraftRemoteStopBeginResult{PlacementJob: placementJob, RemoteJob: remoteJob}, nil
}

func apiMinecraftRemoteReturnBeginResult(current remote.Placement,
	request store.MinecraftRemoteReturnBeginRequest) (store.MinecraftRemoteStopBeginResult, error) {
	if request.VerifiedPermit == nil {
		return store.MinecraftRemoteStopBeginResult{}, errors.New("verified return stop permit is required")
	}
	permit := request.VerifiedPermit.Permit()
	now := time.Unix(permit.IssuedAtUnix, 0).UTC()
	placement, err := remote.AdvancePlacement(current, remote.ActionBeginReturn, remote.PlacementEvidence{
		OwnerID: current.OwnerID, ProfileID: current.ProfileID, TargetID: current.TargetID, Epoch: current.Epoch,
		JobID: permit.JobID, OwnerConfirmed: true, LocalStopped: true, StopPermit: request.VerifiedPermit, Now: now,
	})
	if err != nil {
		return store.MinecraftRemoteStopBeginResult{}, err
	}
	remoteJob := store.MinecraftRemoteJob{JobID: strings.Repeat("3", 32), RunnerID: request.RunnerID, ProfileID: request.ProfileID,
		Kind: store.MinecraftRemoteJobStop, State: store.MinecraftRemoteJobQueued, Phase: store.MinecraftRemoteJobPhaseQueued,
		PlacementRevision: placement.Revision, WorkloadEpoch: placement.Epoch, PlacementJobID: permit.JobID,
		PlacementJobKind: remote.JobReturn, PlacementPhase: remote.PhaseStoppingTarget, StopPermit: &permit,
		StopPermitSignature: request.VerifiedPermit.Signature(), CreatedAt: now, UpdatedAt: now}
	placementJob := store.MinecraftPlacementJob{ID: strings.Repeat("4", 32), ProfileID: request.ProfileID,
		RequestID: request.RequestID, Action: string(remote.ActionBeginReturn), State: "active", WorkflowID: permit.JobID,
		WorkflowKind: remote.JobReturn, PlacementJobID: permit.JobID, PlacementJobKind: remote.JobReturn,
		PriorWorkloadEpoch: request.ExpectedEpoch, WorkloadEpoch: placement.Epoch, ResultingRevision: placement.Revision,
		ResultPlacement: placement, CreatedAt: now, UpdatedAt: now}
	return store.MinecraftRemoteStopBeginResult{PlacementJob: placementJob, RemoteJob: remoteJob}, nil
}

func apiMinecraftRemoteReturnCompletionResult(current remote.Placement, remoteJob store.MinecraftRemoteJob,
	request store.MinecraftRemoteStopCompletionRequest) (store.MinecraftRemoteStopCompletionResult, error) {
	now := time.Now().UTC()
	placement, err := remote.AdvancePlacement(current, remote.ActionTargetStopped, remote.PlacementEvidence{
		OwnerID: current.OwnerID, ProfileID: current.ProfileID, TargetID: current.TargetID, Epoch: current.Epoch, JobID: current.JobID,
		RemoteStopped: true, LocalStopped: true, Now: now,
	})
	if err != nil {
		return store.MinecraftRemoteStopCompletionResult{}, err
	}
	finished := now
	remoteJob.State, remoteJob.Phase, remoteJob.Progress = store.MinecraftRemoteJobSucceeded, store.MinecraftRemoteJobPhaseCompleted, 100
	remoteJob.LeaseID, remoteJob.LeaseExpiresAt = "", time.Time{}
	remoteJob.Result, remoteJob.UpdatedAt, remoteJob.FinishedAt = request.Result, finished, &finished
	placementJob := store.MinecraftPlacementJob{ID: strings.Repeat("5", 32), ProfileID: current.ProfileID,
		RequestID: request.Proof.RequestID, Action: string(remote.ActionTargetStopped), State: "succeeded",
		WorkflowID: current.JobID, WorkflowKind: remote.JobReturn, PlacementJobID: current.JobID,
		PlacementJobKind: remote.JobReturn, PriorWorkloadEpoch: current.Epoch, WorkloadEpoch: placement.Epoch,
		ResultingRevision: placement.Revision, ResultPlacement: placement, CreatedAt: finished, UpdatedAt: finished}
	return store.MinecraftRemoteStopCompletionResult{PlacementJob: placementJob, RemoteJob: remoteJob}, nil
}

func TestMinecraftRemoteReturnStopsBeforeStagingAndKeepsWorldRemote(t *testing.T) {
	server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
	defer repository.Close()
	body := `{"targetId":"` + placement.TargetID + `","expectedRevision":` + strconv.FormatUint(placement.Revision, 10) +
		`,"expectedEpoch":` + strconv.FormatUint(placement.Epoch, 10) + `,"confirmation":"RETURN ` + placement.ProfileID + ` TO LOCAL"}`
	requestPath := "/api/v1/modules/minecraft/server-profiles/" + placement.ProfileID + "/placement/return"
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, requestPath, []byte(body), true,
		"return-stop-stage-request-00001", "homeos-return-stop-idempotency-001")
	queued := httptest.NewRecorder()
	server.Handler().ServeHTTP(queued, request)
	if queued.Code != http.StatusAccepted || fake.returnBeginCalls != 2 || fake.returnBeginRequests[0].VerifiedPermit != nil ||
		fake.returnBeginRequests[1].VerifiedPermit == nil || fake.placement.Phase != remote.PhaseStoppingTarget ||
		fake.placement.JobKind != remote.JobReturn || fake.placement.PermitID == "" ||
		!strings.Contains(queued.Body.String(), `"placementJobKind":"return"`) || strings.Contains(queued.Body.String(), "stopPermitSignature") {
		t.Fatalf("return stop request = %d placement=%#v body=%s", queued.Code, fake.placement, queued.Body.String())
	}
	runnerPrivateKey := installRemoteStopTestRunner(fake, placement.TargetID)
	fake.returnCompletion = func(request store.MinecraftRemoteStopCompletionRequest) (store.MinecraftRemoteStopCompletionResult, error) {
		return apiMinecraftRemoteReturnCompletionResult(fake.placement, fake.returnBeginResult.RemoteJob, request)
	}
	completed := doMinecraftRemoteStopResult(t, server, runnerPrivateKey, placement.TargetID,
		fake.returnBeginResult.RemoteJob.JobID, fake.returnBeginResult.RemoteJob.WorkloadEpoch,
		"6677889900aabbccddeeff0011223344")
	if completed.Code != http.StatusOK || fake.placement.Phase != remote.PhaseStagingReturn ||
		fake.placement.JobKind != remote.JobReturn || fake.placement.ActiveLocation != remote.LocationRemote ||
		fake.placement.RuntimeState != remote.RuntimeStopped || fake.placement.PermitID != "" ||
		!strings.Contains(completed.Body.String(), `"phase":"staging-return"`) {
		t.Fatalf("return stop completion = %d placement=%#v body=%s", completed.Code, fake.placement, completed.Body.String())
	}
}

func apiRemoteRunningPlacement(profileID, runnerID string, revision uint64, verified *remote.VerifiedRemoteStopPermit) remote.Placement {
	ownerID := verified.Permit().OwnerID
	return remote.Placement{OwnerID: ownerID, ProfileID: profileID, ActiveLocation: remote.LocationRemote,
		TargetID: runnerID, RuntimeState: remote.RuntimeRunning, Phase: remote.PhaseIdle,
		Epoch: verified.Epoch() - 1, Revision: revision}
}

func TestMinecraftRemoteStopOwnerRouteSignsPermitAndHidesSecrets(t *testing.T) {
	server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
	defer repository.Close()
	body := remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true)
	response := doOwnerRemoteStop(t, server, codec, ownerKey, body, "nonce-minecraft-remote-stop-success-1", "homeos-remote-stop-idempotency-001")
	if response.Code != http.StatusAccepted || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("remote-stop enqueue = %d profileCalls=%d %s", response.Code, fake.gateHost.profileCalls, response.Body.String())
	}
	if fake.beginCalls != 2 || fake.beginRequest[0].VerifiedPermit != nil || fake.beginRequest[1].VerifiedPermit == nil {
		t.Fatalf("remote-stop begin calls did not distinguish replay probe from signed begin: %#v", fake.beginRequest)
	}
	request := fake.beginRequest[1]
	permit := request.VerifiedPermit.Permit()
	if permit.OwnerID != placement.OwnerID || permit.TargetID != placement.TargetID || permit.ProfileID != placement.ProfileID ||
		permit.JobID == "" || permit.Epoch != placement.Epoch+1 || permit.PermitID == "" || permit.ExpiresAtUnix-permit.IssuedAtUnix != int64(remote.MaxRemoteStopPermitLifetime/time.Second) {
		t.Fatalf("signed remote-stop permit is not bound to the current placement: %#v", permit)
	}
	verified, err := remote.VerifyRemoteStopPermit(permit, request.VerifiedPermit.Signature(), server.minecraftPlacementSigningPublicKey,
		remote.RemoteStopPermitExpectation{OwnerID: placement.OwnerID, TargetID: placement.TargetID, ProfileID: placement.ProfileID,
			JobID: permit.JobID, Epoch: placement.Epoch + 1}, time.Now().UTC())
	if err != nil || !verified.ValidAt(time.Now().UTC()) {
		t.Fatalf("API generated an unverifiable stop permit: verified=%#v err=%v", verified, err)
	}
	for _, secret := range []string{request.VerifiedPermit.Signature(), placement.OwnerID, "user-1", "device-1", request.RequestDigest, `"ownerId"`, `"permitId"`, `"stopPermitSignature"`} {
		if secret != "" && strings.Contains(response.Body.String(), secret) {
			t.Fatalf("remote-stop response leaked sensitive value %q: %s", secret, response.Body.String())
		}
	}
	if !strings.Contains(response.Body.String(), `"phase":"stopping-target"`) || !strings.Contains(response.Body.String(), `"state":"queued"`) {
		t.Fatalf("remote-stop response did not describe the fenced queued job: %s", response.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 10)
	if err != nil || len(events) != 1 || events[0].Action != "minecraft.placement.remote-stop.request" ||
		events[0].Target != placement.ProfileID || events[0].Result != "success" || strings.Contains(events[0].Target, request.RequestDigest) {
		t.Fatalf("remote-stop request audit was not bounded: events=%#v err=%v", events, err)
	}
}

func TestMinecraftRemoteStopOwnerRouteReplaysWithoutResigning(t *testing.T) {
	server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
	defer repository.Close()
	body := remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true)
	first := doOwnerRemoteStop(t, server, codec, ownerKey, body, "nonce-minecraft-remote-stop-replay-1", "homeos-remote-stop-idempotency-002")
	if first.Code != http.StatusAccepted {
		t.Fatalf("initial remote-stop enqueue = %d %s", first.Code, first.Body.String())
	}
	firstSignature := fake.beginRequest[1].VerifiedPermit.Signature()
	replay := doOwnerRemoteStop(t, server, codec, ownerKey, body, "nonce-minecraft-remote-stop-replay-2", "homeos-remote-stop-idempotency-002")
	if replay.Code != http.StatusOK || fake.beginCalls != 3 || strings.Contains(replay.Body.String(), firstSignature) {
		t.Fatalf("remote-stop replay = %d calls=%d body=%s", replay.Code, fake.beginCalls, replay.Body.String())
	}
	if !strings.Contains(replay.Body.String(), `"replayed":true`) {
		t.Fatalf("remote-stop replay was not identified: %s", replay.Body.String())
	}
	conflict := doOwnerRemoteStop(t, server, codec, ownerKey,
		remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch+1, true),
		"nonce-minecraft-remote-stop-conflicting-replay-1", "homeos-remote-stop-idempotency-002")
	if conflict.Code != http.StatusConflict || fake.beginCalls != 4 {
		t.Fatalf("conflicting remote-stop replay = %d calls=%d body=%s", conflict.Code, fake.beginCalls, conflict.Body.String())
	}
}

func TestMinecraftRemoteStopGateProgressionAndResultReplayRepair(t *testing.T) {
	server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
	defer repository.Close()
	ownerBody := remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true)
	queued := doOwnerRemoteStop(t, server, codec, ownerKey, ownerBody,
		"nonce-minecraft-remote-stop-gate-normal-01", "homeos-remote-stop-gate-normal-001")
	if queued.Code != http.StatusAccepted || fake.gateHost.state.Revision != placement.Revision+1 {
		t.Fatalf("remote stop did not synchronize begin fence: %d gate=%#v body=%s", queued.Code, fake.gateHost.state, queued.Body.String())
	}
	if len(fake.gateHost.accepted) != 2 || fake.gateHost.accepted[0] != placement.Revision || fake.gateHost.accepted[1] != placement.Revision+1 {
		t.Fatalf("local gate missed normal begin progression: accepted=%v", fake.gateHost.accepted)
	}
	runnerPrivateKey := installRemoteStopTestRunner(fake, placement.TargetID)
	var completion store.MinecraftRemoteStopCompletionResult
	completionCalls := 0
	fake.completion = func(request store.MinecraftRemoteStopCompletionRequest) (store.MinecraftRemoteStopCompletionResult, error) {
		completionCalls++
		if completionCalls > 1 {
			completion.Replayed = true
			return completion, nil
		}
		completion = apiMinecraftRemoteStopCompletionResult(request)
		return completion, nil
	}
	fake.gateHost.failAll = true
	firstResult := doMinecraftRemoteStopResult(t, server, runnerPrivateKey, placement.TargetID, fake.beginResult.RemoteJob.JobID,
		fake.beginResult.RemoteJob.WorkloadEpoch, "11223344556677889900aabbccddeeff")
	if firstResult.Code != http.StatusServiceUnavailable || !strings.Contains(firstResult.Body.String(), "minecraft_placement_gate_repair_required") ||
		fake.placement.Phase != remote.PhaseIdle || fake.placement.RuntimeState != remote.RuntimeStopped || fake.gateHost.state.Revision != placement.Revision+1 {
		t.Fatalf("failed completion gate sync did not preserve durable placement safely: response=%d placement=%#v gate=%#v body=%s",
			firstResult.Code, fake.placement, fake.gateHost.state, firstResult.Body.String())
	}
	fake.gateHost.failAll = false
	retryResult := doMinecraftRemoteStopResult(t, server, runnerPrivateKey, placement.TargetID, fake.beginResult.RemoteJob.JobID,
		fake.beginResult.RemoteJob.WorkloadEpoch, "223344556677889900aabbccddeeff11")
	if retryResult.Code != http.StatusOK || !strings.Contains(retryResult.Body.String(), `"replayed":true`) ||
		fake.gateHost.state.Revision != completion.PlacementJob.ResultingRevision || completionCalls != 2 {
		t.Fatalf("idempotent signed result retry did not repair local gate: response=%d gate=%#v completionCalls=%d body=%s",
			retryResult.Code, fake.gateHost.state, completionCalls, retryResult.Body.String())
	}
}

func TestMinecraftRemoteStopMissedBeginGateSyncReplaysHistoryInOrder(t *testing.T) {
	server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
	defer repository.Close()
	fake.gateHost.failRevision[placement.Revision+1] = 3
	queued := doOwnerRemoteStop(t, server, codec, ownerKey,
		remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true),
		"nonce-minecraft-remote-stop-gate-missed-begin-1", "homeos-remote-stop-gate-missed-001")
	if queued.Code != http.StatusServiceUnavailable || !strings.Contains(queued.Body.String(), "minecraft_placement_gate_repair_required") ||
		fake.placement.Phase != remote.PhaseStoppingTarget || fake.placement.Revision != placement.Revision+1 || fake.gateHost.state.Revision != placement.Revision {
		t.Fatalf("missed begin gate sync did not preserve durable fence: response=%d placement=%#v gate=%#v body=%s",
			queued.Code, fake.placement, fake.gateHost.state, queued.Body.String())
	}
	runnerPrivateKey := installRemoteStopTestRunner(fake, placement.TargetID)
	fake.completion = func(request store.MinecraftRemoteStopCompletionRequest) (store.MinecraftRemoteStopCompletionResult, error) {
		return apiMinecraftRemoteStopCompletionResult(request), nil
	}
	completed := doMinecraftRemoteStopResult(t, server, runnerPrivateKey, placement.TargetID, fake.beginResult.RemoteJob.JobID,
		fake.beginResult.RemoteJob.WorkloadEpoch, "3344556677889900aabbccddeeff1122")
	if completed.Code != http.StatusOK || fake.gateHost.state.Revision != placement.Revision+2 {
		t.Fatalf("later completion did not repair missed begin gate transition: response=%d gate=%#v body=%s",
			completed.Code, fake.gateHost.state, completed.Body.String())
	}
	if len(fake.gateHost.accepted) < 3 || fake.gateHost.accepted[len(fake.gateHost.accepted)-2] != placement.Revision+1 ||
		fake.gateHost.accepted[len(fake.gateHost.accepted)-1] != placement.Revision+2 {
		t.Fatalf("durable placement snapshots were not replayed in revision order: accepted=%v writes=%v",
			fake.gateHost.accepted, fake.gateHost.writes)
	}
}

func TestMinecraftRemoteStopOwnerIdempotentRetryRepairsGateFailure(t *testing.T) {
	server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
	defer repository.Close()
	fake.gateHost.failRevision[placement.Revision+1] = 3
	body := remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true)
	first := doOwnerRemoteStop(t, server, codec, ownerKey, body,
		"nonce-minecraft-remote-stop-gate-retry-first-1", "homeos-remote-stop-gate-retry-001")
	if first.Code != http.StatusServiceUnavailable || fake.placement.Phase != remote.PhaseStoppingTarget ||
		fake.placement.Revision != placement.Revision+1 || fake.gateHost.state.Revision != placement.Revision {
		t.Fatalf("gate failure rolled back or un-fenced the committed stop: response=%d placement=%#v gate=%#v body=%s",
			first.Code, fake.placement, fake.gateHost.state, first.Body.String())
	}
	retry := doOwnerRemoteStop(t, server, codec, ownerKey, body,
		"nonce-minecraft-remote-stop-gate-retry-second-1", "homeos-remote-stop-gate-retry-001")
	if retry.Code != http.StatusOK || !strings.Contains(retry.Body.String(), `"replayed":true`) ||
		fake.gateHost.state.Revision != placement.Revision+1 || fake.beginCalls != 3 {
		t.Fatalf("same idempotent owner request did not repair the gate: response=%d gate=%#v beginCalls=%d body=%s",
			retry.Code, fake.gateHost.state, fake.beginCalls, retry.Body.String())
	}
}

func TestMinecraftRemoteStopOwnerRouteRejectsUnauthorizedAndUnsafeRequests(t *testing.T) {
	t.Run("non-owner", func(t *testing.T) {
		server, repository, ownerKey, codec := newTestServer(t, "admin")
		defer repository.Close()
		placement := apiRemotePlacement(t, "paper-main", "runner-remote-01")
		fake := &apiMinecraftRemoteStopRepository{Repository: server.repo, placement: placement}
		server.repo = fake
		response := doOwnerRemoteStop(t, server, codec, ownerKey, remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true),
			"nonce-minecraft-remote-stop-nonowner-1", "homeos-remote-stop-idempotency-003")
		if response.Code != http.StatusForbidden || fake.beginCalls != 0 {
			t.Fatalf("non-owner remote stop = %d calls=%d %s", response.Code, fake.beginCalls, response.Body.String())
		}
	})
	t.Run("missing device proof", func(t *testing.T) {
		server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
		defer repository.Close()
		request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
			"/api/v1/modules/minecraft/server-profiles/paper-main/placement/remote-stop",
			[]byte(remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true)), true,
			"nonce-minecraft-remote-stop-no-proof-01", "homeos-remote-stop-idempotency-008")
		request.Header.Del("X-HomeOS-Device-Signature")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized || fake.beginCalls != 0 {
			t.Fatalf("remote stop without device proof = %d calls=%d %s", response.Code, fake.beginCalls, response.Body.String())
		}
	})
	t.Run("missing csrf", func(t *testing.T) {
		server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
		defer repository.Close()
		request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
			"/api/v1/modules/minecraft/server-profiles/paper-main/placement/remote-stop",
			[]byte(remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true)), true,
			"nonce-minecraft-remote-stop-no-csrf-0001", "homeos-remote-stop-idempotency-009")
		request.Header.Del("X-CSRF-Token")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusForbidden || fake.beginCalls != 0 {
			t.Fatalf("remote stop without CSRF proof = %d calls=%d %s", response.Code, fake.beginCalls, response.Body.String())
		}
	})
	t.Run("query rejected", func(t *testing.T) {
		server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
		defer repository.Close()
		request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
			"/api/v1/modules/minecraft/server-profiles/paper-main/placement/remote-stop?unexpected=1",
			[]byte(remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true)), true,
			"nonce-minecraft-remote-stop-query-reject-1", "homeos-remote-stop-idempotency-010")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || fake.beginCalls != 0 {
			t.Fatalf("remote stop with query = %d calls=%d %s", response.Code, fake.beginCalls, response.Body.String())
		}
	})
	t.Run("confirmation required", func(t *testing.T) {
		server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
		defer repository.Close()
		response := doOwnerRemoteStop(t, server, codec, ownerKey, remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, false),
			"nonce-minecraft-remote-stop-unconfirmed-1", "homeos-remote-stop-idempotency-004")
		if response.Code != http.StatusBadRequest || fake.beginCalls != 0 {
			t.Fatalf("unconfirmed remote stop = %d calls=%d %s", response.Code, fake.beginCalls, response.Body.String())
		}
	})
	t.Run("wrong target revision and epoch", func(t *testing.T) {
		for _, test := range []struct {
			name      string
			target    string
			revision  uint64
			epoch     uint64
			requestID string
		}{
			{name: "target", target: "runner-other", revision: 4, epoch: 1, requestID: "nonce-minecraft-remote-stop-wrong-target-1"},
			{name: "revision", target: "runner-remote-01", revision: 99, epoch: 1, requestID: "nonce-minecraft-remote-stop-wrong-revision-1"},
			{name: "epoch", target: "runner-remote-01", revision: 4, epoch: 99, requestID: "nonce-minecraft-remote-stop-wrong-epoch-01"},
		} {
			t.Run(test.name, func(t *testing.T) {
				server, repository, ownerKey, codec, fake, _ := newRemoteStopAPITestServer(t)
				defer repository.Close()
				response := doOwnerRemoteStop(t, server, codec, ownerKey, remoteStopBody(test.target, test.revision, test.epoch, true),
					test.requestID, "homeos-remote-stop-idempotency-005")
				if response.Code != http.StatusConflict || fake.beginCalls != 1 {
					t.Fatalf("stale/wrong remote-stop request = %d calls=%d %s", response.Code, fake.beginCalls, response.Body.String())
				}
			})
		}
	})
	t.Run("idempotency key required", func(t *testing.T) {
		server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
		defer repository.Close()
		body := []byte(remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true))
		request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/modules/minecraft/server-profiles/paper-main/placement/remote-stop",
			body, true, "nonce-minecraft-remote-stop-no-idempotency1")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || fake.beginCalls != 0 {
			t.Fatalf("remote stop without idempotency = %d calls=%d %s", response.Code, fake.beginCalls, response.Body.String())
		}
	})
	t.Run("private key unavailable", func(t *testing.T) {
		server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
		defer repository.Close()
		server.minecraftPlacementSigningPrivateKey = nil
		server.minecraftPlacementSigningPublicKey = nil
		response := doOwnerRemoteStop(t, server, codec, ownerKey, remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true),
			"nonce-minecraft-remote-stop-no-key-0001", "homeos-remote-stop-idempotency-006")
		if response.Code != http.StatusServiceUnavailable || fake.beginCalls != 1 {
			t.Fatalf("remote stop without signing key = %d calls=%d %s", response.Code, fake.beginCalls, response.Body.String())
		}
	})
	t.Run("store failure", func(t *testing.T) {
		server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
		defer repository.Close()
		// The first call asks the store whether this is a replay. The second
		// call receives the signed permit and simulates a durable-store failure.
		fake.beginOverride = func(request store.MinecraftRemoteStopBeginRequest) (store.MinecraftRemoteStopBeginResult, error) {
			if request.VerifiedPermit == nil {
				return store.MinecraftRemoteStopBeginResult{}, store.ErrMinecraftRemoteJobUnavailable
			}
			return store.MinecraftRemoteStopBeginResult{}, errors.New("injected database failure")
		}
		response := doOwnerRemoteStop(t, server, codec, ownerKey, remoteStopBody(placement.TargetID, placement.Revision, placement.Epoch, true),
			"nonce-minecraft-remote-stop-store-failure1", "homeos-remote-stop-idempotency-007")
		if response.Code != http.StatusServiceUnavailable || fake.beginCalls != 2 {
			t.Fatalf("remote stop after store failure = %d calls=%d %s", response.Code, fake.beginCalls, response.Body.String())
		}
	})
}

func TestMinecraftRemoteStopNodeResultRequiresSignedStrictStopProof(t *testing.T) {
	server, repository, _, _ := newTestServer(t, "owner")
	defer repository.Close()
	runnerPublic, runnerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const runnerID = "runner-remote-01"
	finalPlacement := apiRemotePlacement(t, "paper-main", runnerID)
	finalPlacement.RuntimeState = remote.RuntimeStopped
	finalPlacement.Epoch = 2
	finalPlacement.Revision = 3
	gateHost := &apiMinecraftRemoteStopGateHost{state: hostrpc.MinecraftPlacementGateProjection(finalPlacement),
		failRevision: make(map[uint64]int), profileOutput: apiServerProfileOutput(t, finalPlacement.ProfileID, finalPlacement.ProfileID)}
	server.host = gateHost
	fake := &apiMinecraftRemoteStopRepository{Repository: server.repo,
		placement: finalPlacement, gateHost: gateHost,
		placementJobs: []store.MinecraftPlacementJob{apiMinecraftRemoteStopPlacementJob(finalPlacement, "00000000000000000000000000000003")},
		runnerAuth:    store.MinecraftRunnerAuthentication{RunnerID: runnerID, OwnerSubject: "user-1", PublicKey: runnerPublic, State: "active"}}
	var captured store.MinecraftRemoteStopCompletionRequest
	completionCalls := 0
	fake.completion = func(request store.MinecraftRemoteStopCompletionRequest) (store.MinecraftRemoteStopCompletionResult, error) {
		completionCalls++
		captured = request
		if request.Proof.RequestID == "8899aabbccddeeff0011223344556677" {
			return store.MinecraftRemoteStopCompletionResult{}, store.ErrMinecraftRunnerNonceReplay
		}
		return apiMinecraftRemoteStopCompletionResult(request), nil
	}
	server.repo = fake
	jobID := strings.Repeat("a", 32)
	path := "/api/v1/minecraft/runner/" + runnerID + "/jobs/" + jobID + "/stop-result"
	body := []byte(`{"leaseId":"` + strings.Repeat("b", 32) + `","code":"stopped","runtimeState":"stopped","profileId":"paper-main","workloadEpoch":2}`)
	request := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodPost, path, body, "778899aabbccddeeff00112233445566")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || captured.JobID != jobID || captured.LeaseID != strings.Repeat("b", 32) ||
		captured.Proof.RunnerID != runnerID || captured.Result.Code != "stopped" || captured.Result.WorkloadEpoch != 2 {
		t.Fatalf("signed remote-stop result = %d captured=%#v body=%s", response.Code, captured, response.Body.String())
	}
	queryRequest := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodPost, path+"?unexpected=1", body,
		"778899aabbccddeeff00112233445567")
	queryResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(queryResponse, queryRequest)
	if queryResponse.Code != http.StatusBadRequest || completionCalls != 1 {
		t.Fatalf("remote-stop result with query = %d completionCalls=%d %s", queryResponse.Code, completionCalls, queryResponse.Body.String())
	}
	if strings.Contains(response.Body.String(), "stopPermitSignature") || strings.Contains(response.Body.String(), "ownerId") || strings.Contains(response.Body.String(), "requestDigest") {
		t.Fatalf("remote-stop result response leaked internal data: %s", response.Body.String())
	}
	for _, invalid := range []struct {
		name string
		body []byte
	}{
		{name: "non-stopped result", body: []byte(`{"leaseId":"` + strings.Repeat("b", 32) + `","code":"ok","runtimeState":"running","profileId":"paper-main","workloadEpoch":2}`)},
		{name: "unknown signature field", body: []byte(`{"leaseId":"` + strings.Repeat("b", 32) + `","code":"stopped","runtimeState":"stopped","profileId":"paper-main","workloadEpoch":2,"signature":"secret"}`)},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			bad := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodPost, path, invalid.body, "998899aabbccddeeff00112233445566")
			result := httptest.NewRecorder()
			server.Handler().ServeHTTP(result, bad)
			if result.Code != http.StatusBadRequest {
				t.Fatalf("invalid remote-stop result = %d %s", result.Code, result.Body.String())
			}
		})
	}
	tampered := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodPost, path, body, "aa8899aabbccddeeff00112233445566")
	tamperedBody := []byte(strings.ReplaceAll(string(body), `"workloadEpoch":2`, `"workloadEpoch":3`))
	tampered.Body = io.NopCloser(bytes.NewReader(tamperedBody))
	tampered.ContentLength = int64(len(tamperedBody))
	invalidSignature := httptest.NewRecorder()
	server.Handler().ServeHTTP(invalidSignature, tampered)
	if invalidSignature.Code != http.StatusForbidden {
		t.Fatalf("tampered stop result was accepted: %d %s", invalidSignature.Code, invalidSignature.Body.String())
	}
	replayed := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodPost, path, body, "8899aabbccddeeff0011223344556677")
	replayResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayResponse, replayed)
	if replayResponse.Code != http.StatusConflict || !strings.Contains(replayResponse.Body.String(), "runner_request_replayed") {
		t.Fatalf("replayed remote-stop result = %d %s", replayResponse.Code, replayResponse.Body.String())
	}
	fake.completion = func(store.MinecraftRemoteStopCompletionRequest) (store.MinecraftRemoteStopCompletionResult, error) {
		return store.MinecraftRemoteStopCompletionResult{}, errors.New("injected stop completion failure containing internal detail")
	}
	storeFailure := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodPost, path, body, "aa8899aabbccddeeff00112233445566")
	storeFailureResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(storeFailureResponse, storeFailure)
	if storeFailureResponse.Code != http.StatusServiceUnavailable || strings.Contains(storeFailureResponse.Body.String(), "internal detail") {
		t.Fatalf("stop-result store failure was not generic: %d %s", storeFailureResponse.Code, storeFailureResponse.Body.String())
	}
}

func TestMinecraftPlacementSigningKeyConfigIsCopiedAndCleared(t *testing.T) {
	base, repository, _, _ := newTestServer(t, "owner")
	defer repository.Close()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	callerPrivateKey := append(ed25519.PrivateKey(nil), privateKey...)
	callerPublicKey := append(ed25519.PublicKey(nil), publicKey...)
	config := base.config
	config.MinecraftPlacementSigningPrivateKey = callerPrivateKey
	config.MinecraftPlacementSigningPublicKey = callerPublicKey
	server, err := NewServer(config, base.repo, base.identity, base.sessions, base.access, base.jobs)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if !allZeroBytes(callerPrivateKey) {
		t.Fatal("NewServer retained the caller-owned placement signing private-key bytes")
	}
	gotPrivateKey, gotPublicKey, ok := server.minecraftPlacementSigningKeyPair()
	if !ok || !bytes.Equal(gotPrivateKey, privateKey) || !bytes.Equal(gotPublicKey, publicKey) {
		t.Fatal("NewServer did not retain an independent matching placement signing key pair")
	}
	clear(gotPrivateKey)
	clear(gotPublicKey)
	server.Close()
	if len(server.minecraftPlacementSigningPrivateKey) != 0 || len(server.minecraftPlacementSigningPublicKey) != 0 {
		t.Fatal("Server.Close did not release the placement signing key pair")
	}
}

func allZeroBytes(value []byte) bool {
	for _, current := range value {
		if current != 0 {
			return false
		}
	}
	return true
}

func apiMinecraftRemoteStopCompletionResult(request store.MinecraftRemoteStopCompletionRequest) store.MinecraftRemoteStopCompletionResult {
	now := time.Now().UTC()
	placement := remote.Placement{OwnerID: strings.Repeat("a", 32), ProfileID: request.Result.ProfileID, ActiveLocation: remote.LocationRemote,
		TargetID: "runner-remote-01", RuntimeState: remote.RuntimeStopped, Phase: remote.PhaseIdle,
		Epoch: request.Result.WorkloadEpoch, Revision: 3}
	return store.MinecraftRemoteStopCompletionResult{
		PlacementJob: store.MinecraftPlacementJob{ID: strings.Repeat("c", 32), ProfileID: placement.ProfileID,
			Action: string(remote.ActionRemoteStopped), State: "succeeded", WorkflowID: strings.Repeat("d", 32),
			WorkflowKind: remote.JobRemoteStop, PriorWorkloadEpoch: request.Result.WorkloadEpoch,
			WorkloadEpoch: placement.Epoch, ResultingRevision: placement.Revision,
			ResultPlacement: placement, CreatedAt: now, UpdatedAt: now},
		RemoteJob: store.MinecraftRemoteJob{JobID: request.JobID, RunnerID: request.Proof.RunnerID,
			ProfileID: placement.ProfileID, Kind: store.MinecraftRemoteJobStop, State: store.MinecraftRemoteJobSucceeded,
			Phase: store.MinecraftRemoteJobPhaseCompleted, Progress: 100, Result: store.MinecraftRemoteJobResult{
				Code: "stopped", RuntimeState: "stopped", ProfileID: placement.ProfileID, WorkloadEpoch: placement.Epoch},
			CreatedAt: now, UpdatedAt: now, FinishedAt: &now},
	}
}

func newRemoteStopAPITestServer(t *testing.T) (*Server, *store.Store, ed25519.PrivateKey, *auth.SessionCodec, *apiMinecraftRemoteStopRepository, remote.Placement) {
	t.Helper()
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	server.minecraftPlacementSigningPrivateKey = append(ed25519.PrivateKey(nil), privateKey...)
	server.minecraftPlacementSigningPublicKey = append(ed25519.PublicKey(nil), publicKey...)
	placement := apiRemotePlacement(t, "paper-main", "runner-remote-01")
	gateHost := &apiMinecraftRemoteStopGateHost{state: hostrpc.MinecraftPlacementGateProjection(placement),
		failRevision: make(map[uint64]int), profileOutput: apiServerProfileOutput(t, placement.ProfileID, placement.ProfileID)}
	server.host = gateHost
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	if _, err := server.readMinecraftServerProfiles(context.Background()); err != nil {
		t.Fatalf("remote-stop test profile fixture is invalid: %v output=%s", err, gateHost.profileOutput)
	}
	if selected, err := server.selectedMinecraftServerProfile(context.Background()); err != nil || selected != placement.ProfileID {
		t.Fatalf("remote-stop selected-profile fixture is invalid: selected=%q err=%v output=%s", selected, err, gateHost.profileOutput)
	}
	fake := &apiMinecraftRemoteStopRepository{Repository: server.repo, placement: placement, gateHost: gateHost,
		placementJobs: []store.MinecraftPlacementJob{apiMinecraftRemoteStopPlacementJob(placement, "00000000000000000000000000000001")}}
	server.repo = fake
	return server, repository, ownerKey, codec, fake, placement
}

func apiMinecraftRemoteStopPlacementJob(placement remote.Placement, id string) store.MinecraftPlacementJob {
	now := time.Now().UTC()
	return store.MinecraftPlacementJob{ID: id, ProfileID: placement.ProfileID, Action: "test-snapshot", State: "succeeded",
		ResultingRevision: placement.Revision, WorkloadEpoch: placement.Epoch, ResultPlacement: placement, CreatedAt: now, UpdatedAt: now}
}

func apiRemotePlacement(t *testing.T, profileID, runnerID string) remote.Placement {
	t.Helper()
	placement, err := remote.NewLocalPlacement(strings.Repeat("a", 32), profileID, true)
	if err != nil {
		t.Fatal(err)
	}
	placement.ActiveLocation = remote.LocationRemote
	placement.TargetID = runnerID
	if err := remote.ValidatePlacement(placement); err != nil {
		t.Fatalf("test remote placement is invalid: %v", err)
	}
	return placement
}

func remoteStopBody(targetID string, revision, epoch uint64, confirm bool) string {
	confirmed := "false"
	if confirm {
		confirmed = "true"
	}
	return `{"targetId":"` + targetID + `","expectedRevision":` + strconv.FormatUint(revision, 10) +
		`,"expectedEpoch":` + strconv.FormatUint(epoch, 10) + `,"confirm":` + confirmed + `}`
}

func doOwnerRemoteStop(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey,
	body string, requestID, idempotency string) *httptest.ResponseRecorder {
	t.Helper()
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/modules/minecraft/server-profiles/paper-main/placement/remote-stop", []byte(body), true, requestID, idempotency)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}

func installRemoteStopTestRunner(fake *apiMinecraftRemoteStopRepository, runnerID string) ed25519.PrivateKey {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	fake.runnerAuth = store.MinecraftRunnerAuthentication{RunnerID: runnerID, OwnerSubject: "user-1", PublicKey: publicKey, State: "active"}
	return privateKey
}

func doMinecraftRemoteStopResult(t *testing.T, server *Server, runnerPrivateKey ed25519.PrivateKey, runnerID, jobID string,
	epoch uint64, requestID string) *httptest.ResponseRecorder {
	t.Helper()
	body := []byte(`{"leaseId":"` + strings.Repeat("b", 32) + `","code":"stopped","runtimeState":"stopped","profileId":"paper-main","workloadEpoch":` + strconv.FormatUint(epoch, 10) + `}`)
	path := "/api/v1/minecraft/runner/" + runnerID + "/jobs/" + jobID + "/stop-result"
	request := signedMinecraftRunnerRequest(t, runnerPrivateKey, http.MethodPost, path, body, requestID)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}
