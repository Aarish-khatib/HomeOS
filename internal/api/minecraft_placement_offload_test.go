package api

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type apiMinecraftPlacementOffloadRepository struct {
	Repository
	placement        minecraftremote.Placement
	runner           store.MinecraftRunner
	beginRequest     store.MinecraftPlacementTransitionRequest
	beginJob         store.MinecraftPlacementJob
	finalRequest     store.MinecraftPlacementTransitionRequest
	finalJob         store.MinecraftPlacementJob
	lookupCalls      int
	advanceCalls     int
	advanceActions   []minecraftremote.PlacementAction
	jobs             []store.MinecraftPlacementJob
	events           *[]string
	failFinalAdvance int
}

func (r *apiMinecraftPlacementOffloadRepository) GetMinecraftPlacement(_ context.Context, ownerSubject, profileID string) (minecraftremote.Placement, error) {
	if ownerSubject != "user-1" || profileID != r.placement.ProfileID || profileID == "" {
		return minecraftremote.Placement{}, store.ErrMinecraftPlacementNotFound
	}
	return r.placement, nil
}

func (r *apiMinecraftPlacementOffloadRepository) ListMinecraftPlacementJobs(_ context.Context, ownerSubject, profileID string, limit int) ([]store.MinecraftPlacementJob, error) {
	if ownerSubject != "user-1" || profileID != r.placement.ProfileID || limit < 1 {
		return nil, store.ErrMinecraftPlacementNotFound
	}
	return append([]store.MinecraftPlacementJob(nil), r.jobs...), nil
}

func (r *apiMinecraftPlacementOffloadRepository) GetMinecraftRunner(_ context.Context, ownerSubject, runnerID string) (store.MinecraftRunner, error) {
	if ownerSubject != r.runner.OwnerSubject || runnerID != r.runner.ID || r.runner.State != "active" {
		return store.MinecraftRunner{}, store.ErrMinecraftRunnerUnavailable
	}
	return r.runner, nil
}

func (r *apiMinecraftPlacementOffloadRepository) LookupMinecraftPlacementTransition(_ context.Context,
	request store.MinecraftPlacementTransitionRequest, _ time.Time) (minecraftremote.Placement, store.MinecraftPlacementJob, bool, error) {
	r.lookupCalls++
	if request.OwnerSubject != "user-1" || request.DeviceID != "device-1" || request.ProfileID != r.placement.ProfileID {
		return minecraftremote.Placement{}, store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementUnavailable
	}
	switch request.Action {
	case minecraftremote.ActionBeginOffload:
		if r.beginRequest.RequestKey != "" && request.RequestKey == r.beginRequest.RequestKey {
			if !sameOffloadIdempotencyRequest(request, r.beginRequest) {
				return minecraftremote.Placement{}, store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementConflict
			}
			return r.placement, r.beginJob, true, nil
		}
	case minecraftremote.ActionSourceStopped:
		if r.finalRequest.RequestKey != "" && request.RequestKey == r.finalRequest.RequestKey {
			if !sameOffloadIdempotencyRequest(request, r.finalRequest) {
				return minecraftremote.Placement{}, store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementConflict
			}
			return r.placement, r.finalJob, true, nil
		}
	default:
		return minecraftremote.Placement{}, store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementUnavailable
	}
	return r.placement, store.MinecraftPlacementJob{}, false, nil
}

func (r *apiMinecraftPlacementOffloadRepository) AdvanceMinecraftPlacement(_ context.Context,
	request store.MinecraftPlacementTransitionRequest, now time.Time) (store.MinecraftPlacementJob, bool, error) {
	r.advanceCalls++
	r.advanceActions = append(r.advanceActions, request.Action)
	if r.events != nil {
		if request.Action == minecraftremote.ActionBeginOffload {
			*r.events = append(*r.events, "store-begin")
		} else if request.Action == minecraftremote.ActionSourceStopped {
			*r.events = append(*r.events, "store-final")
		}
	}
	if request.Action == minecraftremote.ActionSourceStopped && r.failFinalAdvance > 0 {
		r.failFinalAdvance--
		return store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementUnavailable
	}
	if request.Action == minecraftremote.ActionBeginOffload && r.beginRequest.RequestKey != "" {
		if sameOffloadIdempotencyRequest(request, r.beginRequest) {
			return r.beginJob, true, nil
		}
		return store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementConflict
	}
	if request.Action == minecraftremote.ActionSourceStopped && r.finalRequest.RequestKey != "" {
		if sameOffloadIdempotencyRequest(request, r.finalRequest) {
			return r.finalJob, true, nil
		}
		return store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementConflict
	}
	if r.placement.Revision != request.ExpectedRevision || r.placement.Epoch != request.ExpectedEpoch ||
		r.placement.JobID != request.ExpectedJobID || r.placement.JobKind != request.ExpectedJobKind {
		return store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementConflict
	}
	next, err := minecraftremote.AdvancePlacement(r.placement, request.Action, request.Evidence)
	if err != nil {
		return store.MinecraftPlacementJob{}, false, err
	}
	workflowID, workflowKind := request.ExpectedJobID, request.ExpectedJobKind
	if workflowID == "" {
		workflowID, workflowKind = next.JobID, next.JobKind
	}
	now = now.UTC()
	job := store.MinecraftPlacementJob{
		ID: strings.Repeat("e", 32), ProfileID: request.ProfileID, RequestID: request.RequestID,
		Action: string(request.Action), State: "active", WorkflowID: workflowID, WorkflowKind: workflowKind,
		PlacementJobID: next.JobID, PlacementJobKind: next.JobKind,
		PriorWorkloadEpoch: request.ExpectedEpoch, WorkloadEpoch: next.Epoch,
		ResultingRevision: next.Revision, ResultPlacement: next, CreatedAt: now, UpdatedAt: now,
	}
	r.placement = next
	r.jobs = append(r.jobs, job)
	if request.Action == minecraftremote.ActionBeginOffload {
		r.beginRequest, r.beginJob = request, job
	} else if request.Action == minecraftremote.ActionSourceStopped {
		r.finalRequest, r.finalJob = request, job
	}
	return job, false, nil
}

func sameOffloadIdempotencyRequest(a, b store.MinecraftPlacementTransitionRequest) bool {
	return a.RequestKey == b.RequestKey && a.RequestDigest == b.RequestDigest && a.DeviceID == b.DeviceID &&
		a.ProfileID == b.ProfileID && a.Action == b.Action && a.ExpectedRevision == b.ExpectedRevision &&
		a.ExpectedEpoch == b.ExpectedEpoch && a.ExpectedJobID == b.ExpectedJobID && a.ExpectedJobKind == b.ExpectedJobKind
}

type apiMinecraftPlacementOffloadHost struct {
	*apiMinecraftRemoteStopGateHost
	events          *[]string
	sourceGateCalls int
	stopCalls       int
	failSourceGate  int
	failStop        int
	failFinalGate   bool
	lastSource      hostrpc.MinecraftOffloadSourceRequest
	lastSourceGate  hostrpc.MinecraftSourceStopGateTransition
}

func (h *apiMinecraftPlacementOffloadHost) Call(_ context.Context, _ hostrpc.Operation, _ *manifest.Manifest, _ string) (hostrpc.Response, error) {
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true}, nil
}

func (h *apiMinecraftPlacementOffloadHost) CallMinecraft(ctx context.Context, operation hostrpc.Operation, key, confirmation, requestID string) (hostrpc.Response, error) {
	if operation == hostrpc.ListMinecraftProfiles && h.events != nil {
		*h.events = append(*h.events, "profiles")
	}
	return h.apiMinecraftRemoteStopGateHost.CallMinecraft(ctx, operation, key, confirmation, requestID)
}

func (h *apiMinecraftPlacementOffloadHost) CallMinecraftPlacementGate(ctx context.Context, operation hostrpc.Operation,
	state hostrpc.MinecraftPlacementGateState, requestID string) (hostrpc.Response, error) {
	if state.Phase == minecraftremote.PhaseSnapshotting && h.events != nil {
		*h.events = append(*h.events, "gate-sync")
	}
	if state.Phase == minecraftremote.PhaseSnapshotting && h.failFinalGate {
		return hostrpc.Response{}, errors.New("injected final gate failure")
	}
	return h.apiMinecraftRemoteStopGateHost.CallMinecraftPlacementGate(ctx, operation, state, requestID)
}

func (h *apiMinecraftPlacementOffloadHost) CallMinecraftSourceStopGate(_ context.Context,
	transition hostrpc.MinecraftSourceStopGateTransition, requestID string) error {
	h.sourceGateCalls++
	h.lastSourceGate = transition
	if h.events != nil {
		*h.events = append(*h.events, "source-gate")
	}
	if requestID == "" || hostrpc.ValidateMinecraftSourceStopGateTransition(transition) != nil {
		return errors.New("invalid source-stop gate call")
	}
	if h.failSourceGate > 0 {
		h.failSourceGate--
		return errors.New("injected source-stop gate failure")
	}
	if h.state != transition.ExpectedState && h.state != transition.NextState {
		return errors.New("source-stop gate state mismatch")
	}
	h.state = transition.NextState
	return nil
}

func (h *apiMinecraftPlacementOffloadHost) CallMinecraftOffloadSourceStop(_ context.Context,
	source hostrpc.MinecraftOffloadSourceRequest, requestID string) (hostrpc.MinecraftOffloadSourceStopResult, error) {
	h.stopCalls++
	h.lastSource = source
	if h.events != nil {
		*h.events = append(*h.events, "stop")
	}
	if requestID == "" || hostrpc.ValidateMinecraftOffloadSourceRequest(source) != nil ||
		h.state.Phase != minecraftremote.PhaseStoppingSource || h.state.ProfileID != source.ProfileID ||
		h.state.TargetID != source.TargetID || h.state.JobID != source.JobID || h.state.Epoch != source.Epoch {
		return hostrpc.MinecraftOffloadSourceStopResult{}, errors.New("source-stop request mismatch")
	}
	if h.failStop > 0 {
		h.failStop--
		return hostrpc.MinecraftOffloadSourceStopResult{}, errors.New("injected source-stop failure")
	}
	return hostrpc.MinecraftOffloadSourceStopResult{Stopped: true}, nil
}

type apiMinecraftOffloadStatusReader struct {
	statuses []hearthside.Status
	index    int
	events   *[]string
	readErr  error
}

func (r *apiMinecraftOffloadStatusReader) Read(context.Context) (hearthside.Status, error) {
	if r.events != nil && r.index < len(r.statuses) {
		*r.events = append(*r.events, "status-"+r.statuses[r.index].State)
	}
	if r.readErr != nil {
		return hearthside.Status{}, r.readErr
	}
	if len(r.statuses) == 0 {
		return hearthside.Status{}, errors.New("no status fixture")
	}
	index := r.index
	if index >= len(r.statuses) {
		index = len(r.statuses) - 1
	}
	r.index++
	return r.statuses[index], nil
}

func newMinecraftPlacementOffloadTestServer(t *testing.T) (*Server, *store.Store, ed25519.PrivateKey, *auth.SessionCodec,
	*apiMinecraftPlacementOffloadRepository, *apiMinecraftPlacementOffloadHost, *apiMinecraftOffloadStatusReader, *[]string) {
	t.Helper()
	server, database, ownerKey, codec := newTestServer(t, "owner")
	placement, err := minecraftremote.NewLocalPlacement(strings.Repeat("a", 32), "paper-main", true)
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	events := []string{}
	eventPointer := &events
	repository := &apiMinecraftPlacementOffloadRepository{Repository: server.repo, placement: placement,
		runner: store.MinecraftRunner{ID: "runner-east", OwnerSubject: "user-1", State: "active"}, events: eventPointer}
	baseHost := &apiMinecraftRemoteStopGateHost{state: hostrpc.MinecraftPlacementGateProjection(placement),
		failRevision: make(map[uint64]int), profileOutput: apiServerProfileOutput(t, placement.ProfileID, placement.ProfileID)}
	host := &apiMinecraftPlacementOffloadHost{apiMinecraftRemoteStopGateHost: baseHost, events: eventPointer}
	server.repo = repository
	server.host = host
	statuses := &apiMinecraftOffloadStatusReader{statuses: []hearthside.Status{apiMinecraftStatus("running"), apiMinecraftStatus("stopped")}, events: eventPointer}
	server.minecraftStatus = statuses
	t.Cleanup(func() { database.Close() })
	return server, database, ownerKey, codec, repository, host, statuses, eventPointer
}

func minecraftPlacementOffloadBody(revision uint64, epoch uint64, target, confirmation string) string {
	return `{"targetId":"` + target + `","expectedRevision":` + strconv.FormatUint(revision, 10) +
		`,"expectedEpoch":` + strconv.FormatUint(epoch, 10) + `,"confirmation":"` + confirmation + `"}`
}

func doOwnerMinecraftPlacementOffload(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey,
	body, requestID, idempotency string) *httptest.ResponseRecorder {
	t.Helper()
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/modules/minecraft/server-profiles/paper-main/placement/offload", []byte(body), true, requestID, idempotency)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}

func TestMinecraftPlacementOffloadBeginsStopsProvesAndReplays(t *testing.T) {
	server, _, ownerKey, codec, repository, host, statuses, events := newMinecraftPlacementOffloadTestServer(t)
	body := minecraftPlacementOffloadBody(1, 1, "runner-east", "OFFLOAD paper-main TO runner-east")
	key := "minecraft-placement-offload-idempotency-0001"
	first := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey, body,
		"nonce-minecraft-offload-first-0001", key)
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), `"phase":"snapshotting"`) ||
		!strings.Contains(first.Body.String(), `"runtimeState":"stopped"`) || !strings.Contains(first.Body.String(), `"replayed":false`) ||
		strings.Contains(strings.ToLower(first.Body.String()), "path") || strings.Contains(first.Body.String(), "command") {
		t.Fatalf("offload completion = %d %s", first.Code, first.Body.String())
	}
	if repository.placement.Phase != minecraftremote.PhaseSnapshotting || repository.placement.RuntimeState != minecraftremote.RuntimeStopped ||
		repository.placement.JobID == "" || repository.placement.TargetID != "runner-east" || len(repository.advanceActions) != 2 ||
		repository.advanceActions[0] != minecraftremote.ActionBeginOffload || repository.advanceActions[1] != minecraftremote.ActionSourceStopped {
		t.Fatalf("durable offload transitions = %#v actions=%#v", repository.placement, repository.advanceActions)
	}
	if host.sourceGateCalls != 1 || host.stopCalls != 1 || statuses.index != 2 || host.lastSource.ProfileID != "paper-main" ||
		host.lastSource.TargetID != "runner-east" || host.lastSource.JobID != repository.placement.JobID || host.lastSource.Epoch != repository.placement.Epoch ||
		host.state != hostrpc.MinecraftPlacementGateProjection(repository.placement) {
		t.Fatalf("host/status effects gate=%d stop=%d status=%d gateState=%#v placement=%#v source=%#v",
			host.sourceGateCalls, host.stopCalls, statuses.index, host.state, repository.placement, host.lastSource)
	}
	wantOrder := []string{"store-begin", "source-gate", "stop", "status-stopped", "store-final", "gate-sync"}
	if !containsOrderedEvents(*events, wantOrder) {
		t.Fatalf("offload order missing %v: %v", wantOrder, *events)
	}
	firstStatusCalls, firstStopCalls, firstGateCalls := statuses.index, host.stopCalls, host.sourceGateCalls
	retry := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey, body,
		"nonce-minecraft-offload-replay-0001", key)
	if retry.Code != http.StatusOK || !strings.Contains(retry.Body.String(), `"replayed":true`) ||
		statuses.index != firstStatusCalls || host.stopCalls != firstStopCalls || host.sourceGateCalls != firstGateCalls ||
		host.state != hostrpc.MinecraftPlacementGateProjection(repository.placement) {
		t.Fatalf("exact replay repeated volatile work: status=%d/%d stop=%d/%d sourceGate=%d/%d response=%d %s",
			statuses.index, firstStatusCalls, host.stopCalls, firstStopCalls, host.sourceGateCalls, firstGateCalls, retry.Code, retry.Body.String())
	}
}

func TestMinecraftPlacementOffloadRejectsRegressedEpochOnFinalReplay(t *testing.T) {
	server, _, ownerKey, codec, repository, host, statuses, _ := newMinecraftPlacementOffloadTestServer(t)
	repository.placement.Epoch = 2
	host.state = hostrpc.MinecraftPlacementGateProjection(repository.placement)
	body := minecraftPlacementOffloadBody(1, 2, "runner-east", "OFFLOAD paper-main TO runner-east")
	key := "minecraft-placement-offload-epoch-regression-0001"
	first := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey, body,
		"nonce-minecraft-offload-epoch-first-0001", key)
	if first.Code != http.StatusOK {
		t.Fatalf("setup offload status=%d body=%s", first.Code, first.Body.String())
	}
	stopCalls, statusCalls := host.stopCalls, statuses.index
	// Simulate a store returning a valid but older workload epoch after a
	// completed replay. The immutable result must not be acknowledged against
	// placement that has rolled back to an earlier ownership epoch.
	repository.placement.Epoch = 1
	repository.placement.Revision++
	retry := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey, body,
		"nonce-minecraft-offload-epoch-replay-0001", key)
	if retry.Code != http.StatusServiceUnavailable || host.stopCalls != stopCalls || statuses.index != statusCalls {
		t.Fatalf("epoch-regressed replay was accepted or repeated volatile work: status=%d stop=%d/%d statusReads=%d/%d body=%s",
			retry.Code, host.stopCalls, stopCalls, statuses.index, statusCalls, retry.Body.String())
	}
}

func TestMinecraftPlacementOffloadRepairsExactRetriesAfterFencedFailures(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*apiMinecraftPlacementOffloadRepository, *apiMinecraftPlacementOffloadHost)
		recover   func(*apiMinecraftPlacementOffloadRepository, *apiMinecraftPlacementOffloadHost)
	}{
		{name: "source gate", configure: func(_ *apiMinecraftPlacementOffloadRepository, host *apiMinecraftPlacementOffloadHost) {
			host.failSourceGate = 1
		}},
		{name: "source stop", configure: func(_ *apiMinecraftPlacementOffloadRepository, host *apiMinecraftPlacementOffloadHost) {
			host.failStop = 1
		}},
		{name: "final store", configure: func(repo *apiMinecraftPlacementOffloadRepository, _ *apiMinecraftPlacementOffloadHost) {
			repo.failFinalAdvance = 1
		}},
		{name: "final gate sync", configure: func(_ *apiMinecraftPlacementOffloadRepository, host *apiMinecraftPlacementOffloadHost) {
			host.failFinalGate = true
		},
			recover: func(_ *apiMinecraftPlacementOffloadRepository, host *apiMinecraftPlacementOffloadHost) {
				host.failFinalGate = false
			}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, _, ownerKey, codec, repository, host, statuses, _ := newMinecraftPlacementOffloadTestServer(t)
			if test.configure != nil {
				test.configure(repository, host)
			}
			body := minecraftPlacementOffloadBody(1, 1, "runner-east", "OFFLOAD paper-main TO runner-east")
			key := "minecraft-placement-offload-retry-key-" + strings.ReplaceAll(test.name, " ", "-")
			first := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey, body,
				"nonce-minecraft-offload-failure-"+strings.ReplaceAll(test.name, " ", "-")+"-01", key)
			wantDurablePhase := minecraftremote.PhaseStoppingSource
			if test.name == "final gate sync" {
				wantDurablePhase = minecraftremote.PhaseSnapshotting
			}
			if first.Code < 400 || repository.placement.Phase != wantDurablePhase || repository.placement.JobID == "" ||
				(test.name == "final gate sync" && host.state.Phase != minecraftremote.PhaseStoppingSource) {
				t.Fatalf("failure did not retain the expected durable/root fence: response=%d placement=%#v gate=%#v body=%s", first.Code, repository.placement, host.state, first.Body.String())
			}
			if test.recover != nil {
				test.recover(repository, host)
			}
			retry := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey, body,
				"nonce-minecraft-offload-retry-"+strings.ReplaceAll(test.name, " ", "-")+"-01", key)
			if retry.Code != http.StatusOK || !strings.Contains(retry.Body.String(), `"phase":"snapshotting"`) ||
				repository.placement.Phase != minecraftremote.PhaseSnapshotting || host.state != hostrpc.MinecraftPlacementGateProjection(repository.placement) {
				t.Fatalf("exact retry did not finish same fenced workflow: response=%d placement=%#v gate=%#v body=%s",
					retry.Code, repository.placement, host.state, retry.Body.String())
			}
			wantAdvances := 2
			if test.name == "final store" {
				wantAdvances = 3 // the first final transition attempt fails before commit
			}
			if repository.beginJob.PlacementJobID != repository.placement.JobID || len(repository.advanceActions) != wantAdvances {
				t.Fatalf("retry changed or duplicated workflow: begin=%#v actions=%#v", repository.beginJob, repository.advanceActions)
			}
			if test.name == "source gate" && host.stopCalls != 1 {
				t.Fatalf("source-gate retry stop calls = %d, want one", host.stopCalls)
			}
			if test.name == "source stop" && host.stopCalls != 2 {
				t.Fatalf("source-stop retry calls = %d, want two idempotent calls", host.stopCalls)
			}
			if test.name == "final store" && (host.stopCalls != 2 || statuses.index != 3) {
				t.Fatalf("final-store retry did not re-prove stop: stop=%d status=%d", host.stopCalls, statuses.index)
			}
			if test.name == "final gate sync" && (host.stopCalls != 1 || statuses.index != 2) {
				t.Fatalf("final-gate replay repeated stop/status: stop=%d status=%d", host.stopCalls, statuses.index)
			}
		})
	}
}

func TestMinecraftPlacementOffloadRejectsChangedBodyAndMalformedRequests(t *testing.T) {
	validBody := minecraftPlacementOffloadBody(1, 1, "runner-east", "OFFLOAD paper-main TO runner-east")
	t.Run("changed body under same key", func(t *testing.T) {
		server, _, ownerKey, codec, repository, host, _, _ := newMinecraftPlacementOffloadTestServer(t)
		// Leave the first request durably fenced by failing its source-stop gate.
		host.failSourceGate = 1
		key := "minecraft-placement-offload-changed-body-0001"
		first := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey, validBody,
			"nonce-minecraft-offload-changed-body-01", key)
		if first.Code < 400 || repository.placement.Phase != minecraftremote.PhaseStoppingSource {
			t.Fatalf("setup did not leave fenced begin: %d %#v %s", first.Code, repository.placement, first.Body.String())
		}
		changed := minecraftPlacementOffloadBody(2, 1, "runner-east", "OFFLOAD paper-main TO runner-east")
		response := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey, changed,
			"nonce-minecraft-offload-changed-body-02", key)
		if response.Code != http.StatusConflict || host.stopCalls != 0 {
			t.Fatalf("changed request was not refused: status=%d stop=%d body=%s", response.Code, host.stopCalls, response.Body.String())
		}
	})

	tests := []struct {
		name   string
		body   string
		target string
	}{
		{name: "invalid confirmation", body: minecraftPlacementOffloadBody(1, 1, "runner-east", "OFFLOAD paper-main TO another-runner")},
		{name: "duplicate field", body: strings.TrimSuffix(validBody, "}") + `,"targetId":"runner-east"}`},
		{name: "unknown field", body: strings.TrimSuffix(validBody, "}") + `,"extra":true}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, _, ownerKey, codec, repository, host, _, _ := newMinecraftPlacementOffloadTestServer(t)
			response := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey, test.body,
				"nonce-minecraft-offload-invalid-"+strings.ReplaceAll(test.name, " ", "-")+"-01",
				"minecraft-placement-offload-invalid-"+strings.ReplaceAll(test.name, " ", "-")+"-01")
			if response.Code != http.StatusBadRequest || repository.advanceCalls != 0 || host.stopCalls != 0 {
				t.Fatalf("malformed offload request status=%d advance=%d stop=%d body=%s", response.Code, repository.advanceCalls, host.stopCalls, response.Body.String())
			}
		})
	}
	t.Run("query rejected", func(t *testing.T) {
		server, _, ownerKey, codec, repository, host, _, _ := newMinecraftPlacementOffloadTestServer(t)
		request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
			"/api/v1/modules/minecraft/server-profiles/paper-main/placement/offload?x=1", []byte(validBody), true,
			"nonce-minecraft-offload-query-0001", "minecraft-placement-offload-query-0001")
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || repository.advanceCalls != 0 || host.stopCalls != 0 {
			t.Fatalf("query offload status=%d advance=%d stop=%d body=%s", response.Code, repository.advanceCalls, host.stopCalls, response.Body.String())
		}
	})
}

func TestMinecraftPlacementOffloadRequiresRunningStatusSelectedProfileAndActiveTarget(t *testing.T) {
	tests := []struct {
		name       string
		configure  func(*Server, *apiMinecraftPlacementOffloadRepository, *apiMinecraftPlacementOffloadHost, *apiMinecraftOffloadStatusReader)
		wantStatus int
	}{
		{name: "initial server stopped", configure: func(_ *Server, _ *apiMinecraftPlacementOffloadRepository, _ *apiMinecraftPlacementOffloadHost, status *apiMinecraftOffloadStatusReader) {
			status.statuses[0] = apiMinecraftStatus("stopped")
		}, wantStatus: http.StatusConflict},
		{name: "initial status missing process proof", configure: func(_ *Server, _ *apiMinecraftPlacementOffloadRepository, _ *apiMinecraftPlacementOffloadHost, status *apiMinecraftOffloadStatusReader) {
			stopped := apiMinecraftStatus("running")
			stopped.Service.JavaProcessInUnit = false
			status.statuses[0] = stopped
		}, wantStatus: http.StatusServiceUnavailable},
		{name: "wrong selected profile", configure: func(_ *Server, _ *apiMinecraftPlacementOffloadRepository, host *apiMinecraftPlacementOffloadHost, _ *apiMinecraftOffloadStatusReader) {
			host.profileOutput = apiServerProfileOutput(t, "paper-alt", "paper-main", "paper-alt")
		}, wantStatus: http.StatusConflict},
		{name: "no selected profile", configure: func(_ *Server, _ *apiMinecraftPlacementOffloadRepository, host *apiMinecraftPlacementOffloadHost, _ *apiMinecraftOffloadStatusReader) {
			host.profileOutput = apiServerProfileOutput(t, "", "paper-main")
		}, wantStatus: http.StatusConflict},
		{name: "inactive target", configure: func(_ *Server, repo *apiMinecraftPlacementOffloadRepository, _ *apiMinecraftPlacementOffloadHost, _ *apiMinecraftOffloadStatusReader) {
			repo.runner.State = "inactive"
		}, wantStatus: http.StatusConflict},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, _, ownerKey, codec, repository, host, status, _ := newMinecraftPlacementOffloadTestServer(t)
			if test.configure != nil {
				test.configure(server, repository, host, status)
			}
			response := doOwnerMinecraftPlacementOffload(t, server, codec, ownerKey,
				minecraftPlacementOffloadBody(1, 1, "runner-east", "OFFLOAD paper-main TO runner-east"),
				"nonce-minecraft-offload-prereq-"+strings.ReplaceAll(test.name, " ", "-")+"-01",
				"minecraft-placement-offload-prereq-"+strings.ReplaceAll(test.name, " ", "-")+"-01")
			if response.Code != test.wantStatus || repository.placement.Revision != 1 || host.sourceGateCalls != 0 || host.stopCalls != 0 {
				t.Fatalf("offload prerequisites status=%d want=%d placement=%#v gate=%d stop=%d body=%s",
					response.Code, test.wantStatus, repository.placement, host.sourceGateCalls, host.stopCalls, response.Body.String())
			}
		})
	}
}

func containsOrderedEvents(events, expected []string) bool {
	next := 0
	for _, event := range events {
		if next < len(expected) && event == expected[next] {
			next++
		}
	}
	return next == len(expected)
}
