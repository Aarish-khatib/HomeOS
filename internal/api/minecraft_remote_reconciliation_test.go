package api

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/hostrpc"
	"homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

func (r *apiMinecraftRemoteStopRepository) EnqueueMinecraftRemoteReconciliation(_ context.Context,
	request store.MinecraftRemoteReconciliationEnqueueRequest, _ time.Time) (store.MinecraftRemoteReconciliationEnqueueResult, error) {
	r.reconciliationEnqueueCalls++
	r.reconciliationRequests = append(r.reconciliationRequests, request)
	if r.reconciliationEnqueue != nil {
		return r.reconciliationEnqueue(request)
	}
	return store.MinecraftRemoteReconciliationEnqueueResult{RemoteJob: r.reconciliationJob, Placement: r.placement}, nil
}

func (r *apiMinecraftRemoteStopRepository) CompleteMinecraftRemoteReconciliation(_ context.Context,
	request store.MinecraftRemoteReconciliationCompletionRequest, _ time.Time) (store.MinecraftRemoteReconciliationCompletionResult, error) {
	r.reconciliationResultRequests = append(r.reconciliationResultRequests, request)
	if r.reconciliationComplete == nil {
		return store.MinecraftRemoteReconciliationCompletionResult{}, store.ErrMinecraftRemoteJobUnavailable
	}
	result, err := r.reconciliationComplete(request)
	if err == nil && !result.Replayed {
		r.placement = result.Placement
		if result.Placement.Revision > 0 {
			revision := strconv.FormatUint(result.Placement.Revision, 16)
			r.placementJobs = append(r.placementJobs, apiMinecraftRemoteStopPlacementJob(result.Placement,
				strings.Repeat("0", 32-len(revision))+revision))
		}
	}
	return result, err
}

func (r *apiMinecraftRemoteStopRepository) GetMinecraftRemoteJob(ctx context.Context, ownerSubject, profileID, jobID string) (store.MinecraftRemoteJob, error) {
	if ownerSubject == "user-1" && profileID == r.returnBeginResult.RemoteJob.ProfileID && jobID == r.returnBeginResult.RemoteJob.JobID && jobID != "" {
		return r.returnBeginResult.RemoteJob, nil
	}
	if ownerSubject == "user-1" && profileID == r.reconciliationJob.ProfileID && jobID == r.reconciliationJob.JobID {
		return r.reconciliationJob, nil
	}
	reader, ok := r.Repository.(interface {
		GetMinecraftRemoteJob(context.Context, string, string, string) (store.MinecraftRemoteJob, error)
	})
	if !ok {
		return store.MinecraftRemoteJob{}, store.ErrMinecraftRemoteJobNotFound
	}
	return reader.GetMinecraftRemoteJob(ctx, ownerSubject, profileID, jobID)
}

func (r *apiMinecraftRemoteStopRepository) RecordMinecraftRunnerHeartbeat(ctx context.Context, proof store.MinecraftRunnerNodeProof,
	update store.MinecraftRunnerHeartbeatUpdate, now time.Time) error {
	repository, ok := r.Repository.(interface {
		RecordMinecraftRunnerHeartbeat(context.Context, store.MinecraftRunnerNodeProof, store.MinecraftRunnerHeartbeatUpdate, time.Time) error
	})
	if !ok {
		return store.ErrMinecraftRunnerUnavailable
	}
	return repository.RecordMinecraftRunnerHeartbeat(ctx, proof, update, now)
}

func (r *apiMinecraftRemoteStopRepository) LeaseMinecraftRemoteJob(ctx context.Context, proof store.MinecraftRunnerNodeProof,
	now time.Time) (store.MinecraftRemoteJob, bool, error) {
	repository, ok := r.Repository.(interface {
		LeaseMinecraftRemoteJob(context.Context, store.MinecraftRunnerNodeProof, time.Time) (store.MinecraftRemoteJob, bool, error)
	})
	if !ok {
		return store.MinecraftRemoteJob{}, false, store.ErrMinecraftRemoteJobUnavailable
	}
	return repository.LeaseMinecraftRemoteJob(ctx, proof, now)
}

func (r *apiMinecraftRemoteStopRepository) UpdateMinecraftRemoteJob(ctx context.Context, request store.MinecraftRemoteJobUpdateRequest,
	now time.Time) (store.MinecraftRemoteJob, error) {
	repository, ok := r.Repository.(interface {
		UpdateMinecraftRemoteJob(context.Context, store.MinecraftRemoteJobUpdateRequest, time.Time) (store.MinecraftRemoteJob, error)
	})
	if !ok {
		return store.MinecraftRemoteJob{}, store.ErrMinecraftRemoteJobUnavailable
	}
	return repository.UpdateMinecraftRemoteJob(ctx, request, now)
}

func TestMinecraftRemoteReconciliationOwnerRouteRequiresStrictConfirmation(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		path string
		want int
	}{
		{name: "confirmation false", body: `{"targetId":"runner-remote-01","expectedRevision":11,"expectedEpoch":8,"placementJobId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confirm":false}`, want: http.StatusBadRequest},
		{name: "missing confirmation", body: `{"targetId":"runner-remote-01","expectedRevision":11,"expectedEpoch":8,"placementJobId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, want: http.StatusBadRequest},
		{name: "unknown field", body: `{"targetId":"runner-remote-01","expectedRevision":11,"expectedEpoch":8,"placementJobId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confirm":true,"force":true}`, want: http.StatusBadRequest},
		{name: "query rejected", body: `{"targetId":"runner-remote-01","expectedRevision":11,"expectedEpoch":8,"placementJobId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confirm":true}`, path: "?force=true", want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, repository, ownerKey, codec, fake, current := newMinecraftRemoteReconciliationAPITestServer(t)
			defer repository.Close()
			response := doMinecraftRemoteReconciliationOwner(t, server, codec, ownerKey, current, test.body, test.path,
				"00112233445566778899aabbccddeeff", "homeos-minecraft-reconcile-idempotency-001")
			if response.Code != test.want || fake.reconciliationEnqueueCalls != 0 {
				t.Fatalf("invalid reconciliation request = %d calls=%d body=%s", response.Code, fake.reconciliationEnqueueCalls, response.Body.String())
			}
		})
	}
}

func TestMinecraftRemoteReconciliationOwnerRouteQueuesConfirmedWorkflow(t *testing.T) {
	server, repository, ownerKey, codec, fake, current := newMinecraftRemoteReconciliationAPITestServer(t)
	defer repository.Close()
	response := doMinecraftRemoteReconciliationOwner(t, server, codec, ownerKey, current,
		minecraftRemoteReconciliationOwnerBody(current), "", "10112233445566778899aabbccddeeff", "homeos-minecraft-reconcile-idempotency-002")
	if response.Code != http.StatusAccepted || fake.reconciliationEnqueueCalls != 1 || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("confirmed reconciliation enqueue = %d calls=%d body=%s", response.Code, fake.reconciliationEnqueueCalls, response.Body.String())
	}
	request := fake.reconciliationRequests[0]
	if request.OwnerSubject != "user-1" || request.DeviceID != "device-1" || request.RunnerID != current.TargetID ||
		request.ProfileID != current.ProfileID || request.ExpectedRevision != current.Revision || request.ExpectedEpoch != current.Epoch ||
		request.PlacementJobID != current.JobID || request.Audit.Action != "minecraft.placement.remote-stop.reconcile.request" {
		t.Fatalf("owner request was not bound to exact workflow: %#v", request)
	}
	for _, secret := range []string{request.RequestDigest, current.OwnerID, "device-1", "ownerSubject", "requestDigest", "permitId", "permitSignature"} {
		if strings.Contains(response.Body.String(), secret) {
			t.Fatalf("owner response leaked internal value %q: %s", secret, response.Body.String())
		}
	}
}

func TestMinecraftRemoteReconciliationOwnerReplayRepairsGateAfterResolution(t *testing.T) {
	server, repository, ownerKey, codec, fake, uncertain := newMinecraftRemoteReconciliationAPITestServer(t)
	defer repository.Close()
	stable := uncertain
	stable.Phase = remote.PhaseIdle
	stable.RuntimeState = remote.RuntimeStopped
	stable.JobID, stable.JobKind = "", ""
	stable.PermitID, stable.PermitExpiresAt = "", 0
	stable.Revision++
	if err := remote.ValidatePlacement(stable); err != nil {
		t.Fatalf("stable remote placement fixture: %v", err)
	}
	fake.placement = stable
	fake.placementJobs = append(fake.placementJobs, apiMinecraftRemoteStopPlacementJob(stable, strings.Repeat("e", 32)))
	// Simulate a lost post-commit gate sync: the root gate is still uncertain.
	fake.gateHost.state = hostrpcProjectionForTest(uncertain)
	fake.reconciliationJob.State = store.MinecraftRemoteJobSucceeded
	fake.reconciliationJob.Phase = store.MinecraftRemoteJobPhaseCompleted
	fake.reconciliationJob.Progress = 100
	fake.reconciliationEnqueue = func(request store.MinecraftRemoteReconciliationEnqueueRequest) (store.MinecraftRemoteReconciliationEnqueueResult, error) {
		if request.ExpectedRevision != uncertain.Revision {
			return store.MinecraftRemoteReconciliationEnqueueResult{}, store.ErrMinecraftRemoteJobConflict
		}
		return store.MinecraftRemoteReconciliationEnqueueResult{RemoteJob: fake.reconciliationJob, Placement: stable, Replayed: true}, nil
	}
	response := doMinecraftRemoteReconciliationOwner(t, server, codec, ownerKey, uncertain,
		minecraftRemoteReconciliationOwnerBody(uncertain), "", "20112233445566778899aabbccddeeff", "homeos-minecraft-reconcile-idempotency-003")
	if response.Code != http.StatusOK || fake.reconciliationEnqueueCalls != 1 || fake.reconciliationRequests[0].ExpectedRevision != uncertain.Revision {
		t.Fatalf("old-revision replay after resolution = %d calls=%d body=%s", response.Code, fake.reconciliationEnqueueCalls, response.Body.String())
	}
	if fake.gateHost.state.Revision != stable.Revision || fake.gateHost.state.RuntimeState != remote.RuntimeStopped ||
		fake.gateHost.state.Phase != remote.PhaseIdle {
		t.Fatalf("idempotent owner replay did not repair stable gate: %#v", fake.gateHost.state)
	}
}

func TestMinecraftRemoteReconciliationOwnerGateFailureStaysFencedAndRetryRepairs(t *testing.T) {
	server, repository, ownerKey, codec, fake, current := newMinecraftRemoteReconciliationAPITestServer(t)
	defer repository.Close()
	first := true
	fake.reconciliationEnqueue = func(_ store.MinecraftRemoteReconciliationEnqueueRequest) (store.MinecraftRemoteReconciliationEnqueueResult, error) {
		if first {
			first = false
			fake.gateHost.failRevision[current.Revision] += 2
			return store.MinecraftRemoteReconciliationEnqueueResult{RemoteJob: fake.reconciliationJob, Placement: current}, nil
		}
		return store.MinecraftRemoteReconciliationEnqueueResult{RemoteJob: fake.reconciliationJob, Placement: current, Replayed: true}, nil
	}
	key := "homeos-minecraft-reconcile-idempotency-004"
	firstResponse := doMinecraftRemoteReconciliationOwner(t, server, codec, ownerKey, current,
		minecraftRemoteReconciliationOwnerBody(current), "", "30112233445566778899aabbccddeeff", key)
	if firstResponse.Code != http.StatusServiceUnavailable || !strings.Contains(firstResponse.Body.String(), "placement_gate_repair_required") ||
		fake.reconciliationEnqueueCalls != 1 || fake.placement.Phase != remote.PhaseUncertain || fake.gateHost.state.Phase != remote.PhaseUncertain {
		t.Fatalf("gate failure did not remain fenced for same-key repair: code=%d calls=%d placement=%#v gate=%#v body=%s",
			firstResponse.Code, fake.reconciliationEnqueueCalls, fake.placement, fake.gateHost.state, firstResponse.Body.String())
	}
	fake.gateHost.failRevision[current.Revision] = 0
	retry := doMinecraftRemoteReconciliationOwner(t, server, codec, ownerKey, current,
		minecraftRemoteReconciliationOwnerBody(current), "", "40112233445566778899aabbccddeeff", key)
	if retry.Code != http.StatusOK || fake.reconciliationEnqueueCalls != 2 || !strings.Contains(retry.Body.String(), `"replayed":true`) {
		t.Fatalf("same-key gate repair retry = %d calls=%d body=%s", retry.Code, fake.reconciliationEnqueueCalls, retry.Body.String())
	}
}

func TestMinecraftRemoteReconciliationSignedNonDecisiveResultNeedsNoLocalProof(t *testing.T) {
	server, repository, _, _, fake, current := newMinecraftRemoteReconciliationAPITestServer(t)
	defer repository.Close()
	runnerKey := installRemoteStopTestRunner(fake, current.TargetID)
	server.minecraftStatus = nil
	var captured store.MinecraftRemoteReconciliationCompletionRequest
	fake.reconciliationComplete = func(request store.MinecraftRemoteReconciliationCompletionRequest) (store.MinecraftRemoteReconciliationCompletionResult, error) {
		captured = request
		job := fake.reconciliationJob
		job.State, job.Phase, job.Progress = store.MinecraftRemoteJobSucceeded, store.MinecraftRemoteJobPhaseCompleted, 100
		job.Result = request.Result
		return store.MinecraftRemoteReconciliationCompletionResult{RemoteJob: job, Placement: current}, nil
	}
	observedAt := time.Now().UTC().Truncate(time.Second)
	body := []byte(`{"leaseId":"` + strings.Repeat("1", 32) + `","state":"succeeded","code":"ok","runtimeState":"unknown","healthState":"unknown","workloadEpoch":` + jsonUint(current.Epoch) + `,"profileId":"` + current.ProfileID + `","observedAt":"` + observedAt.Format(time.RFC3339) + `"}`)
	response := doMinecraftRemoteReconciliationResult(t, server, runnerKey, fake.reconciliationJob, body, "50112233445566778899aabbccddeeff")
	if response.Code != http.StatusOK || len(fake.reconciliationResultRequests) != 1 || captured.LocalEvidence != nil ||
		captured.Result.RuntimeState != "unknown" || current.Phase != remote.PhaseUncertain {
		t.Fatalf("non-decisive signed result required local proof or changed placement: %d captured=%#v body=%s",
			response.Code, captured, response.Body.String())
	}
}

func TestMinecraftRemoteReconciliationAcceptsFreshFailedLocalStoppedProof(t *testing.T) {
	server, repository, _, _, fake, current := newMinecraftRemoteReconciliationAPITestServer(t)
	defer repository.Close()
	runnerKey := installRemoteStopTestRunner(fake, current.TargetID)
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("failed")}
	var captured store.MinecraftRemoteReconciliationCompletionRequest
	fake.reconciliationComplete = func(request store.MinecraftRemoteReconciliationCompletionRequest) (store.MinecraftRemoteReconciliationCompletionResult, error) {
		captured = request
		if request.LocalEvidence == nil {
			return store.MinecraftRemoteReconciliationCompletionResult{}, store.ErrMinecraftRemoteJobConflict
		}
		stable, err := remote.AdvancePlacement(current, remote.ActionReconcileTargetStopped, remote.PlacementEvidence{
			OwnerID: current.OwnerID, ProfileID: current.ProfileID, TargetID: current.TargetID, JobID: current.JobID,
			Epoch: current.Epoch, LocalStopped: true, RemoteStopped: true, Now: time.Now().UTC(),
		})
		if err != nil {
			return store.MinecraftRemoteReconciliationCompletionResult{}, err
		}
		job := fake.reconciliationJob
		job.State, job.Phase, job.Progress = store.MinecraftRemoteJobSucceeded, store.MinecraftRemoteJobPhaseCompleted, 100
		job.Result = request.Result
		return store.MinecraftRemoteReconciliationCompletionResult{RemoteJob: job, Placement: stable}, nil
	}
	observedAt := time.Now().UTC().Truncate(time.Second)
	body := []byte(`{"leaseId":"` + strings.Repeat("1", 32) + `","state":"succeeded","code":"ok","runtimeState":"stopped","healthState":"unready","workloadEpoch":` + jsonUint(current.Epoch) + `,"profileId":"` + current.ProfileID + `","observedAt":"` + observedAt.Format(time.RFC3339) + `"}`)
	response := doMinecraftRemoteReconciliationResult(t, server, runnerKey, fake.reconciliationJob, body, "60112233445566778899aabbccddeeff")
	if response.Code != http.StatusOK || captured.LocalEvidence == nil || captured.LocalEvidence.SystemdActiveState != "failed" ||
		!captured.LocalEvidence.CgroupVerified || captured.LocalEvidence.JavaProcessInUnit || fake.placement.Phase != remote.PhaseIdle ||
		fake.gateHost.state.Phase != remote.PhaseIdle || fake.gateHost.state.RuntimeState != remote.RuntimeStopped {
		t.Fatalf("fresh failed-service local proof was not accepted and synchronized: code=%d captured=%#v placement=%#v gate=%#v body=%s",
			response.Code, captured.LocalEvidence, fake.placement, fake.gateHost.state, response.Body.String())
	}
}

func newMinecraftRemoteReconciliationAPITestServer(t *testing.T) (*Server, *store.Store, ed25519.PrivateKey,
	*auth.SessionCodec, *apiMinecraftRemoteStopRepository, remote.Placement) {
	t.Helper()
	server, repository, ownerKey, codec, fake, placement := newRemoteStopAPITestServer(t)
	placement.JobID, placement.JobKind = strings.Repeat("f", 32), remote.JobRemoteStop
	placement.Phase, placement.RuntimeState = remote.PhaseUncertain, remote.RuntimeUnknown
	placement.Epoch, placement.Revision = 8, 11
	placement.PermitID, placement.PermitExpiresAt = strings.Repeat("b", 32), time.Now().Add(10*time.Minute).Unix()
	if err := remote.ValidatePlacement(placement); err != nil {
		repository.Close()
		t.Fatalf("uncertain remote placement fixture is invalid: %v", err)
	}
	fake.placement = placement
	fake.gateHost.state = hostrpcProjectionForTest(placement)
	fake.placementJobs = []store.MinecraftPlacementJob{apiMinecraftRemoteStopPlacementJob(placement, strings.Repeat("c", 32))}
	fake.reconciliationJob = store.MinecraftRemoteJob{JobID: strings.Repeat("d", 32), RunnerID: placement.TargetID,
		ProfileID: placement.ProfileID, Kind: store.MinecraftRemoteJobStatus, State: store.MinecraftRemoteJobQueued,
		Phase: store.MinecraftRemoteJobPhaseQueued, Progress: 0, PlacementRevision: placement.Revision,
		WorkloadEpoch: placement.Epoch, PlacementJobID: placement.JobID, PlacementJobKind: remote.JobRemoteStop,
		PlacementPhase: remote.PhaseUncertain, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	server.repo = fake
	return server, repository, ownerKey, codec, fake, placement
}

func doMinecraftRemoteReconciliationOwner(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey,
	current remote.Placement, body, query, requestID, requestKey string) *httptest.ResponseRecorder {
	t.Helper()
	target := "/api/v1/modules/minecraft/server-profiles/" + current.ProfileID + "/placement/reconcile-remote-stop" + query
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, target, []byte(body), true, requestID, requestKey)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}

func minecraftRemoteReconciliationOwnerBody(current remote.Placement) string {
	return `{"targetId":"` + current.TargetID + `","expectedRevision":` + jsonUint(current.Revision) +
		`,"expectedEpoch":` + jsonUint(current.Epoch) + `,"placementJobId":"` + current.JobID + `","confirm":true}`
}

func doMinecraftRemoteReconciliationResult(t *testing.T, server *Server, runnerPrivateKey ed25519.PrivateKey,
	job store.MinecraftRemoteJob, body []byte, requestID string) *httptest.ResponseRecorder {
	t.Helper()
	path := "/api/v1/minecraft/runner/" + job.RunnerID + "/jobs/" + job.JobID + "/result"
	request := signedMinecraftRunnerRequest(t, runnerPrivateKey, http.MethodPost, path, body, requestID)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}

func hostrpcProjectionForTest(placement remote.Placement) hostrpc.MinecraftPlacementGateState {
	return hostrpc.MinecraftPlacementGateProjection(placement)
}

func jsonUint(value uint64) string {
	return strconv.FormatUint(value, 10)
}
