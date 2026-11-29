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
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type apiMinecraftPlacementBackupRepository struct {
	Repository
	placement      minecraftremote.Placement
	runner         store.MinecraftRunner
	jobs           []store.MinecraftPlacementJob
	savedRequest   store.MinecraftPlacementTransitionRequest
	savedJob       store.MinecraftPlacementJob
	lookupCalls    int
	advanceCalls   int
	advanceFailure error
}

func (r *apiMinecraftPlacementBackupRepository) GetMinecraftPlacement(_ context.Context, ownerSubject, profileID string) (minecraftremote.Placement, error) {
	if ownerSubject != "user-1" || profileID != r.placement.ProfileID || r.placement.ProfileID == "" {
		return minecraftremote.Placement{}, store.ErrMinecraftPlacementNotFound
	}
	return r.placement, nil
}

func (r *apiMinecraftPlacementBackupRepository) ListMinecraftPlacementJobs(_ context.Context, ownerSubject, profileID string, limit int) ([]store.MinecraftPlacementJob, error) {
	if ownerSubject != "user-1" || profileID != r.placement.ProfileID || limit < 1 {
		return nil, store.ErrMinecraftPlacementNotFound
	}
	return append([]store.MinecraftPlacementJob(nil), r.jobs...), nil
}

func (r *apiMinecraftPlacementBackupRepository) GetMinecraftRunner(_ context.Context, ownerSubject, runnerID string) (store.MinecraftRunner, error) {
	if ownerSubject != r.runner.OwnerSubject || runnerID != r.runner.ID || r.runner.State != "active" {
		return store.MinecraftRunner{}, store.ErrMinecraftRunnerUnavailable
	}
	return r.runner, nil
}

func (r *apiMinecraftPlacementBackupRepository) LookupMinecraftPlacementTransition(_ context.Context,
	request store.MinecraftPlacementTransitionRequest, _ time.Time) (minecraftremote.Placement, store.MinecraftPlacementJob, bool, error) {
	r.lookupCalls++
	if request.OwnerSubject != "user-1" || request.DeviceID != "device-1" || request.ProfileID != r.placement.ProfileID {
		return minecraftremote.Placement{}, store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementUnavailable
	}
	if r.savedRequest.RequestKey != "" && request.RequestKey == r.savedRequest.RequestKey {
		if request.RequestDigest != r.savedRequest.RequestDigest || request.Action != r.savedRequest.Action ||
			request.ExpectedRevision != r.savedRequest.ExpectedRevision || request.ExpectedEpoch != r.savedRequest.ExpectedEpoch ||
			request.ExpectedJobID != r.savedRequest.ExpectedJobID || request.ExpectedJobKind != r.savedRequest.ExpectedJobKind ||
			request.DeviceID != r.savedRequest.DeviceID {
			return minecraftremote.Placement{}, store.MinecraftPlacementJob{}, false, store.ErrMinecraftPlacementConflict
		}
		return r.placement, r.savedJob, true, nil
	}
	return r.placement, store.MinecraftPlacementJob{}, false, nil
}

func (r *apiMinecraftPlacementBackupRepository) AdvanceMinecraftPlacement(_ context.Context,
	request store.MinecraftPlacementTransitionRequest, now time.Time) (store.MinecraftPlacementJob, bool, error) {
	r.advanceCalls++
	if r.advanceFailure != nil {
		return store.MinecraftPlacementJob{}, false, r.advanceFailure
	}
	if r.savedRequest.RequestKey != "" {
		if request.RequestKey == r.savedRequest.RequestKey && request.RequestDigest == r.savedRequest.RequestDigest {
			return r.savedJob, true, nil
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
	now = now.UTC()
	job := store.MinecraftPlacementJob{ID: strings.Repeat("f", 32), ProfileID: request.ProfileID, RequestID: request.RequestID,
		Action: string(request.Action), State: "active", WorkflowID: request.ExpectedJobID, WorkflowKind: minecraftremote.JobOffload,
		PlacementJobID: next.JobID, PlacementJobKind: next.JobKind, PriorWorkloadEpoch: request.ExpectedEpoch,
		WorkloadEpoch: next.Epoch, ResultingRevision: next.Revision, ResultPlacement: next, CreatedAt: now, UpdatedAt: now}
	r.savedRequest, r.savedJob, r.placement = request, job, next
	r.jobs = append(r.jobs, job)
	return job, false, nil
}

type apiMinecraftPlacementBackupHost struct {
	*apiMinecraftRemoteStopGateHost
	backupResult hostrpc.MinecraftPlacementBackupResult
	backupErr    error
	backupCalls  int
}

func (h *apiMinecraftPlacementBackupHost) CallMinecraftPlacementBackup(_ context.Context, profileID, confirmation, jobID string,
	epoch uint64, requestID string) (hostrpc.MinecraftPlacementBackupResult, error) {
	h.backupCalls++
	if profileID != "paper-main" || confirmation != "CREATE BACKUP FOR paper-main" || jobID != strings.Repeat("b", 32) || epoch != 1 || requestID == "" {
		return hostrpc.MinecraftPlacementBackupResult{}, errors.New("unexpected placement backup binding")
	}
	return h.backupResult, h.backupErr
}

func TestMinecraftPlacementBackupCommitsAndReplaysWithoutCreatingSecondBackup(t *testing.T) {
	server, database, ownerKey, codec := newTestServer(t, "owner")
	defer database.Close()
	placement := apiMinecraftSnapshottingPlacement(t)
	gate := &apiMinecraftRemoteStopGateHost{state: hostrpc.MinecraftPlacementGateProjection(placement),
		failRevision: make(map[uint64]int), profileOutput: apiServerProfileOutput(t, placement.ProfileID, placement.ProfileID)}
	host := &apiMinecraftPlacementBackupHost{apiMinecraftRemoteStopGateHost: gate, backupResult: hostrpc.MinecraftPlacementBackupResult{
		BackupID: strings.Repeat("d", 32), SHA256: strings.Repeat("e", 64), SizeBytes: 4096, ProfileID: placement.ProfileID,
		HearthsideBuild: "1.0.0-rc.43", Family: "paper", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1",
	}}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	fake := &apiMinecraftPlacementBackupRepository{Repository: server.repo, placement: placement,
		runner: store.MinecraftRunner{ID: placement.TargetID, OwnerSubject: "user-1", State: "active"}}
	server.repo = fake
	body := minecraftPlacementBackupBody(placement, true)
	first := doOwnerMinecraftPlacementBackup(t, server, codec, ownerKey, body,
		"nonce-minecraft-placement-backup-first-0001", "minecraft-placement-backup-idempotency-0001")
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), `"phase":"staging-target"`) ||
		strings.Contains(first.Body.String(), "path") || strings.Contains(first.Body.String(), "gameVersion") ||
		!strings.Contains(first.Body.String(), `"replayed":false`) || host.backupCalls != 1 || fake.advanceCalls != 1 ||
		fake.placement.Phase != minecraftremote.PhaseStagingTarget || gate.state != hostrpc.MinecraftPlacementGateProjection(fake.placement) {
		t.Fatalf("placement backup completion = %d backupCalls=%d advanceCalls=%d state=%#v gate=%#v body=%s",
			first.Code, host.backupCalls, fake.advanceCalls, fake.placement, gate.state, first.Body.String())
	}
	profileCalls := gate.profileCalls
	retry := doOwnerMinecraftPlacementBackup(t, server, codec, ownerKey, body,
		"nonce-minecraft-placement-backup-retry-0001", "minecraft-placement-backup-idempotency-0001")
	if retry.Code != http.StatusOK || !strings.Contains(retry.Body.String(), `"replayed":true`) || host.backupCalls != 1 ||
		fake.advanceCalls != 1 || gate.profileCalls != profileCalls || gate.state != hostrpc.MinecraftPlacementGateProjection(fake.placement) {
		t.Fatalf("same-key retry repeated backup or failed gate sync: response=%d backups=%d advance=%d profileCalls=%d/%d gate=%#v body=%s",
			retry.Code, host.backupCalls, fake.advanceCalls, gate.profileCalls, profileCalls, gate.state, retry.Body.String())
	}
}

func TestMinecraftPlacementBackupReplayReturnsSavedJobAfterLaterPlacement(t *testing.T) {
	server, database, ownerKey, codec := newTestServer(t, "owner")
	defer database.Close()
	placement := apiMinecraftSnapshottingPlacement(t)
	gate := &apiMinecraftRemoteStopGateHost{state: hostrpc.MinecraftPlacementGateProjection(placement),
		failRevision: make(map[uint64]int), profileOutput: apiServerProfileOutput(t, placement.ProfileID, placement.ProfileID)}
	host := &apiMinecraftPlacementBackupHost{apiMinecraftRemoteStopGateHost: gate, backupResult: hostrpc.MinecraftPlacementBackupResult{
		BackupID: strings.Repeat("d", 32), SHA256: strings.Repeat("e", 64), SizeBytes: 4096, ProfileID: placement.ProfileID,
		HearthsideBuild: "1.0.0-rc.43", Family: "paper", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1",
	}}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	fake := &apiMinecraftPlacementBackupRepository{Repository: server.repo, placement: placement,
		runner: store.MinecraftRunner{ID: placement.TargetID, OwnerSubject: "user-1", State: "active"}}
	server.repo = fake
	body := minecraftPlacementBackupBody(placement, true)
	created := doOwnerMinecraftPlacementBackup(t, server, codec, ownerKey, body,
		"nonce-minecraft-placement-backup-later-first-01", "minecraft-placement-backup-later-key-0001")
	if created.Code != http.StatusOK {
		t.Fatalf("create backup transition = %d %s", created.Code, created.Body.String())
	}
	saved := fake.savedJob
	fake.placement = minecraftremote.Placement{OwnerID: placement.OwnerID, ProfileID: placement.ProfileID,
		ActiveLocation: minecraftremote.LocationRemote, TargetID: placement.TargetID, RuntimeState: minecraftremote.RuntimeRunning,
		Phase: minecraftremote.PhaseIdle, Epoch: placement.Epoch + 1, Revision: saved.ResultingRevision + 4,
		BackupID: saved.ResultPlacement.BackupID, BackupSHA256: saved.ResultPlacement.BackupSHA256, BackupBytes: saved.ResultPlacement.BackupBytes}
	if err := minecraftremote.ValidatePlacement(fake.placement); err != nil {
		t.Fatalf("later placement fixture invalid: %v", err)
	}
	gate.state = hostrpc.MinecraftPlacementGateProjection(fake.placement)
	profileCalls := gate.profileCalls
	retry := doOwnerMinecraftPlacementBackup(t, server, codec, ownerKey, body,
		"nonce-minecraft-placement-backup-later-retry-01", "minecraft-placement-backup-later-key-0001")
	if retry.Code != http.StatusOK || !strings.Contains(retry.Body.String(), `"replayed":true`) ||
		!strings.Contains(retry.Body.String(), `"revision":`+strconv.FormatUint(saved.ResultingRevision, 10)) || host.backupCalls != 1 ||
		fake.advanceCalls != 1 || gate.profileCalls != profileCalls || gate.state != hostrpc.MinecraftPlacementGateProjection(fake.placement) {
		t.Fatalf("later-state replay did not return original job safely: response=%d backups=%d gate=%#v body=%s",
			retry.Code, host.backupCalls, gate.state, retry.Body.String())
	}
}

func TestMinecraftPlacementBackupRejectsOutsideSnapshottingWithoutHostBackup(t *testing.T) {
	server, database, ownerKey, codec := newTestServer(t, "owner")
	defer database.Close()
	placement := apiMinecraftSnapshottingPlacement(t)
	placement.Phase = minecraftremote.PhaseStoppingSource
	placement.RuntimeState = minecraftremote.RuntimeUnknown
	if err := minecraftremote.ValidatePlacement(placement); err != nil {
		t.Fatalf("stopping-source fixture invalid: %v", err)
	}
	gate := &apiMinecraftRemoteStopGateHost{state: hostrpc.MinecraftPlacementGateProjection(placement),
		failRevision: make(map[uint64]int), profileOutput: apiServerProfileOutput(t, placement.ProfileID, placement.ProfileID)}
	host := &apiMinecraftPlacementBackupHost{apiMinecraftRemoteStopGateHost: gate}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	fake := &apiMinecraftPlacementBackupRepository{Repository: server.repo, placement: placement,
		runner: store.MinecraftRunner{ID: placement.TargetID, OwnerSubject: "user-1", State: "active"}}
	server.repo = fake
	response := doOwnerMinecraftPlacementBackup(t, server, codec, ownerKey, minecraftPlacementBackupBody(placement, true),
		"nonce-minecraft-placement-backup-wrongphase-1", "minecraft-placement-backup-wrongphase-001")
	if response.Code != http.StatusConflict || host.backupCalls != 0 || fake.advanceCalls != 0 {
		t.Fatalf("backup outside snapshotting = %d calls=%d advance=%d %s", response.Code, host.backupCalls, fake.advanceCalls, response.Body.String())
	}
}

func TestMinecraftPlacementBackupRejectsTargetThatDiffersFromPlacement(t *testing.T) {
	server, database, ownerKey, codec, fake, host, placement := newMinecraftPlacementBackupAPITestServer(t)
	defer database.Close()
	body := strings.Replace(minecraftPlacementBackupBody(placement, true), `"targetId":"runner-east"`, `"targetId":"runner-other"`, 1)
	response := doOwnerMinecraftPlacementBackup(t, server, codec, ownerKey, body,
		"nonce-minecraft-placement-backup-target-mismatch-1", "minecraft-placement-backup-target-mismatch1")
	if response.Code != http.StatusConflict || host.backupCalls != 0 || fake.advanceCalls != 0 {
		t.Fatalf("target mismatch = %d backup=%d advance=%d body=%s", response.Code, host.backupCalls, fake.advanceCalls, response.Body.String())
	}
}

func TestMinecraftPlacementBackupFailsClosedForChangedBindingsAndFailedDependencies(t *testing.T) {
	tests := []struct {
		name            string
		configure       func(*Server, *apiMinecraftPlacementBackupRepository, *apiMinecraftPlacementBackupHost)
		wantStatus      int
		wantBackupCalls int
		wantAdvanceCall int
	}{
		{name: "revoked target", configure: func(_ *Server, repository *apiMinecraftPlacementBackupRepository, _ *apiMinecraftPlacementBackupHost) {
			repository.runner.State = "revoked"
		}, wantStatus: http.StatusConflict},
		{name: "different selected profile", configure: func(_ *Server, _ *apiMinecraftPlacementBackupRepository, host *apiMinecraftPlacementBackupHost) {
			host.profileOutput = apiServerProfileOutput(t, "paper-alt", "paper-main", "paper-alt")
		}, wantStatus: http.StatusConflict},
		{name: "server still running", configure: func(server *Server, _ *apiMinecraftPlacementBackupRepository, _ *apiMinecraftPlacementBackupHost) {
			server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("running")}
		}, wantStatus: http.StatusConflict},
		{name: "stale stopped observation", configure: func(server *Server, _ *apiMinecraftPlacementBackupRepository, _ *apiMinecraftPlacementBackupHost) {
			status := apiMinecraftStatus("stopped")
			status.ObservedAt = time.Now().UTC().Add(-31 * time.Second)
			server.minecraftStatus = apiMinecraftStatusReader{status: status}
		}, wantStatus: http.StatusServiceUnavailable},
		{name: "Hearthside failure", configure: func(_ *Server, _ *apiMinecraftPlacementBackupRepository, host *apiMinecraftPlacementBackupHost) {
			host.backupErr = errors.New("injected Hearthside failure")
		}, wantStatus: http.StatusServiceUnavailable, wantBackupCalls: 1},
		{name: "Hearthside metadata mismatch", configure: func(_ *Server, _ *apiMinecraftPlacementBackupRepository, host *apiMinecraftPlacementBackupHost) {
			host.backupResult.SoftwareVersion = "different-build"
		}, wantStatus: http.StatusServiceUnavailable, wantBackupCalls: 1},
		{name: "CAS conflict after backup", configure: func(_ *Server, repository *apiMinecraftPlacementBackupRepository, _ *apiMinecraftPlacementBackupHost) {
			repository.advanceFailure = store.ErrMinecraftPlacementConflict
		}, wantStatus: http.StatusConflict, wantBackupCalls: 1, wantAdvanceCall: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, database, ownerKey, codec, fake, host, placement := newMinecraftPlacementBackupAPITestServer(t)
			defer database.Close()
			test.configure(server, fake, host)
			response := doOwnerMinecraftPlacementBackup(t, server, codec, ownerKey, minecraftPlacementBackupBody(placement, true),
				"nonce-minecraft-placement-backup-failure-"+strings.ReplaceAll(test.name, " ", "-")[:12],
				"minecraft-placement-backup-failure-"+strings.ReplaceAll(test.name, " ", "-"))
			if response.Code != test.wantStatus || host.backupCalls != test.wantBackupCalls || fake.advanceCalls != test.wantAdvanceCall {
				t.Fatalf("failed closed response=%d want=%d backupCalls=%d want=%d advanceCalls=%d want=%d body=%s",
					response.Code, test.wantStatus, host.backupCalls, test.wantBackupCalls, fake.advanceCalls, test.wantAdvanceCall, response.Body.String())
			}
		})
	}
}

func TestMinecraftPlacementBackupGateFailureRecoversByExactReplay(t *testing.T) {
	server, database, ownerKey, codec, fake, host, placement := newMinecraftPlacementBackupAPITestServer(t)
	defer database.Close()
	gate := host.apiMinecraftRemoteStopGateHost
	gate.failRevision[placement.Revision+1] = 2
	body := minecraftPlacementBackupBody(placement, true)
	const key = "minecraft-placement-backup-gate-retry-0001"
	first := doOwnerMinecraftPlacementBackup(t, server, codec, ownerKey, body,
		"nonce-minecraft-placement-backup-gate-first-0001", key)
	if first.Code != http.StatusServiceUnavailable || fake.placement.Phase != minecraftremote.PhaseStagingTarget ||
		host.backupCalls != 1 || fake.advanceCalls != 1 || gate.state.Revision != placement.Revision {
		t.Fatalf("gate failure did not fail closed after durable commit: status=%d state=%#v backup=%d advance=%d gate=%#v body=%s",
			first.Code, fake.placement, host.backupCalls, fake.advanceCalls, gate.state, first.Body.String())
	}
	profileCalls := gate.profileCalls
	retry := doOwnerMinecraftPlacementBackup(t, server, codec, ownerKey, body,
		"nonce-minecraft-placement-backup-gate-retry-0001", key)
	if retry.Code != http.StatusOK || !strings.Contains(retry.Body.String(), `"replayed":true`) || host.backupCalls != 1 ||
		fake.advanceCalls != 1 || gate.profileCalls != profileCalls || gate.state != hostrpc.MinecraftPlacementGateProjection(fake.placement) {
		t.Fatalf("exact retry did not repair committed gate without another backup: status=%d backup=%d advance=%d gate=%#v body=%s",
			retry.Code, host.backupCalls, fake.advanceCalls, gate.state, retry.Body.String())
	}
}

func newMinecraftPlacementBackupAPITestServer(t *testing.T) (*Server, *store.Store, ed25519.PrivateKey, *auth.SessionCodec,
	*apiMinecraftPlacementBackupRepository, *apiMinecraftPlacementBackupHost, minecraftremote.Placement) {
	t.Helper()
	server, database, ownerKey, codec := newTestServer(t, "owner")
	placement := apiMinecraftSnapshottingPlacement(t)
	gate := &apiMinecraftRemoteStopGateHost{state: hostrpc.MinecraftPlacementGateProjection(placement),
		failRevision: make(map[uint64]int), profileOutput: apiServerProfileOutput(t, placement.ProfileID, placement.ProfileID)}
	host := &apiMinecraftPlacementBackupHost{apiMinecraftRemoteStopGateHost: gate, backupResult: hostrpc.MinecraftPlacementBackupResult{
		BackupID: strings.Repeat("d", 32), SHA256: strings.Repeat("e", 64), SizeBytes: 4096, ProfileID: placement.ProfileID,
		HearthsideBuild: "1.0.0-rc.43", Family: "paper", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1",
	}}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	fake := &apiMinecraftPlacementBackupRepository{Repository: server.repo, placement: placement,
		runner: store.MinecraftRunner{ID: placement.TargetID, OwnerSubject: "user-1", State: "active"}}
	server.repo = fake
	return server, database, ownerKey, codec, fake, host, placement
}

func apiMinecraftSnapshottingPlacement(t *testing.T) minecraftremote.Placement {
	t.Helper()
	placement, err := minecraftremote.NewLocalPlacement(strings.Repeat("a", 32), "paper-main", false)
	if err != nil {
		t.Fatal(err)
	}
	placement, err = minecraftremote.AdvancePlacement(placement, minecraftremote.ActionBeginOffload, minecraftremote.PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: "runner-east", JobID: strings.Repeat("b", 32),
		Epoch: placement.Epoch, OwnerConfirmed: true, Now: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	placement, err = minecraftremote.AdvancePlacement(placement, minecraftremote.ActionSourceStopped, minecraftremote.PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: placement.TargetID, JobID: placement.JobID,
		Epoch: placement.Epoch, SourceStopped: true, LocalStopped: true, Now: time.Now().UTC(),
	})
	if err != nil || minecraftremote.ValidatePlacement(placement) != nil {
		t.Fatalf("snapshotting placement is invalid: %#v err=%v", placement, err)
	}
	return placement
}

func minecraftPlacementBackupBody(placement minecraftremote.Placement, confirmed bool) string {
	confirmation := ""
	if confirmed {
		confirmation = "CREATE BACKUP FOR " + placement.ProfileID
	}
	return `{"targetId":"` + placement.TargetID + `","jobId":"` + placement.JobID + `","expectedRevision":` +
		strconv.FormatUint(placement.Revision, 10) + `,"expectedEpoch":` + strconv.FormatUint(placement.Epoch, 10) + `,"confirmation":"` + confirmation + `"}`
}

func doOwnerMinecraftPlacementBackup(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey,
	body, requestID, idempotency string) *httptest.ResponseRecorder {
	t.Helper()
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/modules/minecraft/server-profiles/paper-main/placement/backup", []byte(body), true, requestID, idempotency)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}
