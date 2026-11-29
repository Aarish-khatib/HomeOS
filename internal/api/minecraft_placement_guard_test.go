package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/hostrpc"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type apiPlacementTestRepository struct {
	Repository
	store      *store.Store
	placements map[string]minecraftremote.Placement
}

func (r *apiPlacementTestRepository) GetMinecraftPlacement(ctx context.Context, ownerSubject, profileID string) (minecraftremote.Placement, error) {
	if placement, ok := r.placements[profileID]; ok {
		return placement, nil
	}
	return r.store.GetMinecraftPlacement(ctx, ownerSubject, profileID)
}

func (r *apiPlacementTestRepository) CreateInitialMinecraftPlacement(ctx context.Context, request store.MinecraftPlacementCreateRequest, now time.Time) (store.MinecraftPlacementJob, bool, error) {
	return r.store.CreateInitialMinecraftPlacement(ctx, request, now)
}

func useAPITestPlacements(server *Server, repository *store.Store, placements ...minecraftremote.Placement) {
	values := make(map[string]minecraftremote.Placement, len(placements))
	for _, placement := range placements {
		values[placement.ProfileID] = placement
	}
	server.repo = &apiPlacementTestRepository{Repository: server.repo, store: repository, placements: values}
}

func apiLocalPlacement(t *testing.T, profileID string, running bool) minecraftremote.Placement {
	t.Helper()
	placement, err := minecraftremote.NewLocalPlacement(strings.Repeat("a", 32), profileID, running)
	if err != nil {
		t.Fatal(err)
	}
	return placement
}

func apiServerProfileOutput(t *testing.T, activeID string, profileIDs ...string) []byte {
	t.Helper()
	profiles := make([]hearthside.MinecraftServerProfile, 0, len(profileIDs))
	for _, id := range profileIDs {
		profiles = append(profiles, hearthside.MinecraftServerProfile{
			ProfileID: id, Name: "Test " + id, Family: "paper", MinecraftVersion: "1.21.4", SoftwareVersion: "paper-build-1",
			JavaMajorVersion: 21, MemoryMiB: 2048, InstallState: "ready", Active: id == activeID, Available: true,
		})
	}
	output, err := json.Marshal(struct {
		Version  int                                 `json:"version"`
		Profiles []hearthside.MinecraftServerProfile `json:"profiles"`
	}{Version: 1, Profiles: profiles})
	if err != nil {
		t.Fatal(err)
	}
	return output
}

func apiMinecraftStatus(state string) hearthside.Status {
	active, substate := "inactive", "dead"
	javaInUnit := false
	if state == "running" {
		active, substate = "active", "running"
		javaInUnit = true
	}
	if state == "failed" {
		active = "failed"
	}
	return hearthside.Status{
		SchemaVersion: 2, ModuleID: "minecraft", Provider: "hearthside", ObservedAt: time.Now().UTC(), State: state,
		Service: &hearthside.ServiceStatus{Unit: "minecraft-server-kit.service", LoadState: "loaded", ActiveState: active, SubState: substate, Result: "success",
			CgroupVerified: true, JavaProcessInUnit: javaInUnit},
	}
}

func TestMinecraftLocalPlacementGuardBlocksRemoteMigrationAndUncertain(t *testing.T) {
	for _, test := range []struct {
		name      string
		placement func(*testing.T) minecraftremote.Placement
	}{
		{name: "remote ownership", placement: func(t *testing.T) minecraftremote.Placement {
			p := apiLocalPlacement(t, "paper-main", false)
			p.ActiveLocation, p.TargetID = minecraftremote.LocationRemote, "runner-1"
			return p
		}},
		{name: "migration pending", placement: func(t *testing.T) minecraftremote.Placement {
			p := apiLocalPlacement(t, "paper-main", false)
			p, err := minecraftremote.AdvancePlacement(p, minecraftremote.ActionBeginOffload, minecraftremote.PlacementEvidence{
				OwnerID: p.OwnerID, ProfileID: p.ProfileID, TargetID: "runner-1", JobID: strings.Repeat("b", 32), Epoch: p.Epoch, OwnerConfirmed: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{name: "uncertain ownership", placement: func(t *testing.T) minecraftremote.Placement {
			p := apiLocalPlacement(t, "paper-main", false)
			p, err := minecraftremote.AdvancePlacement(p, minecraftremote.ActionBeginOffload, minecraftremote.PlacementEvidence{
				OwnerID: p.OwnerID, ProfileID: p.ProfileID, TargetID: "runner-1", JobID: strings.Repeat("c", 32), Epoch: p.Epoch, OwnerConfirmed: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			p, err = minecraftremote.AdvancePlacement(p, minecraftremote.ActionMarkUncertain, minecraftremote.PlacementEvidence{
				OwnerID: p.OwnerID, ProfileID: p.ProfileID, TargetID: p.TargetID, JobID: p.JobID, Epoch: p.Epoch,
			})
			if err != nil {
				t.Fatal(err)
			}
			return p
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, repository, privateKey, codec := newTestServer(t, "")
			defer repository.Close()
			if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
				t.Fatal(err)
			}
			placement := test.placement(t)
			useAPITestPlacements(server, repository, placement)
			host := &apiMinecraftControlHost{profileOutput: apiServerProfileOutput(t, "paper-main", "paper-main")}
			server.host = host
			response := httptest.NewRecorder()
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/minecraft/server/start", nil, true,
				"nonce-mc-placement-"+strings.ReplaceAll(test.name, " ", "-")+"-01")
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusConflict || host.calls != 1 || host.lastOperation != hostrpc.ListMinecraftProfiles {
				t.Fatalf("unsafe local start was not blocked: status=%d calls=%d last=%s body=%s", response.Code, host.calls, host.lastOperation, response.Body.String())
			}
		})
	}
}

func TestMinecraftLocalPlacementInitializationIsOwnerOnlyAndIdempotent(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	host := &apiMinecraftControlHost{profileOutput: apiServerProfileOutput(t, "paper-main", "paper-main")}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	path := "/api/v1/modules/minecraft/server-profiles/paper-main/placement/initialize"
	key := strings.Repeat("initialize-local-placement-", 1)
	adminRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, path, nil, true, "nonce-mc-place-admin-001", key)
	adminResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusForbidden || host.calls != 0 {
		t.Fatalf("non-owner initialized local placement: status=%d calls=%d body=%s", adminResponse.Code, host.calls, adminResponse.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("running")}
	running := httptest.NewRecorder()
	server.Handler().ServeHTTP(running, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, nil, true, "nonce-mc-place-running", strings.Repeat("running-placement-key-", 1)))
	if running.Code != http.StatusConflict || !strings.Contains(running.Body.String(), "minecraft_server_must_be_stopped") || len(host.gateCalls) != 0 {
		t.Fatalf("first ownership initialization while running was not blocked: status=%d gateCalls=%v body=%s", running.Code, host.gateCalls, running.Body.String())
	}
	first := httptest.NewRecorder()
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	server.Handler().ServeHTTP(first, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, nil, true, "nonce-mc-place-owner-001", key))
	if first.Code != http.StatusCreated || first.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("owner initialization = %d headers=%v body=%s", first.Code, first.Header(), first.Body.String())
	}
	var placement minecraftremote.Placement
	if err := json.Unmarshal(first.Body.Bytes(), &placement); err != nil {
		t.Fatal(err)
	}
	if placement.ProfileID != "paper-main" || placement.OwnerID == "user-1" || len(placement.OwnerID) != 32 ||
		placement.ActiveLocation != minecraftremote.LocationLocal || placement.RuntimeState != minecraftremote.RuntimeStopped {
		t.Fatalf("initial placement did not preserve opaque owner and observed state: %#v", placement)
	}
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	replay := httptest.NewRecorder()
	server.Handler().ServeHTTP(replay, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, nil, true, "nonce-mc-place-owner-replay", key))
	var replayed minecraftremote.Placement
	if err := json.Unmarshal(replay.Body.Bytes(), &replayed); err != nil {
		t.Fatal(err)
	}
	if replay.Code != http.StatusOK || replayed != placement {
		t.Fatalf("initialization replay did not return the original placement: status=%d original=%#v replay=%#v body=%s", replay.Code, placement, replayed, replay.Body.String())
	}
	if len(host.gateCalls) != 3 || host.gateCalls[0] != hostrpc.ProvisionMinecraftPlacementGate ||
		host.gateCalls[1] != hostrpc.ProvisionMinecraftPlacementGate || host.gateCalls[2] != hostrpc.WriteMinecraftPlacementGate {
		t.Fatalf("selected profile initialization did not provision once and sync by write on replay: %v", host.gateCalls)
	}

	advanced := placement
	advanced.Revision++
	server.repo = &apiPlacementTestRepository{Repository: repository, store: repository,
		placements: map[string]minecraftremote.Placement{"paper-main": advanced}}
	host.gateCalls = nil
	advancedRetry := httptest.NewRecorder()
	server.Handler().ServeHTTP(advancedRetry, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, nil, true,
		"nonce-mc-place-owner-advanced", key))
	if advancedRetry.Code != http.StatusOK || len(host.gateCalls) != 1 || host.gateCalls[0] != hostrpc.WriteMinecraftPlacementGate ||
		host.gateState.Revision != advanced.Revision {
		t.Fatalf("selected placement retry did not write-sync the current revision: status=%d calls=%v state=%#v body=%s",
			advancedRetry.Code, host.gateCalls, host.gateState, advancedRetry.Body.String())
	}

	remote := advanced
	remote.ActiveLocation = minecraftremote.LocationRemote
	remote.TargetID = "runner-1"
	remote.Epoch++
	remote.Revision++
	if err := minecraftremote.ValidatePlacement(remote); err != nil {
		t.Fatalf("invalid remote test placement: %v", err)
	}
	server.repo = &apiPlacementTestRepository{Repository: repository, store: repository,
		placements: map[string]minecraftremote.Placement{"paper-main": remote}}
	host.gateCalls = nil
	remoteRetry := httptest.NewRecorder()
	server.Handler().ServeHTTP(remoteRetry, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, nil, true,
		"nonce-mc-place-owner-remote", key))
	if remoteRetry.Code != http.StatusConflict || !strings.Contains(remoteRetry.Body.String(), "minecraft_server_not_locally_owned") || len(host.gateCalls) != 0 {
		t.Fatalf("initialization overwrote a remote placement: status=%d calls=%v body=%s", remoteRetry.Code, host.gateCalls, remoteRetry.Body.String())
	}
}

func TestMinecraftNonselectedLocalPlacementInitializationDoesNotTouchActiveGate(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	host := &apiMinecraftControlHost{profileOutput: apiServerProfileOutput(t, "paper-main", "paper-main", "fabric-secondary")}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	server.repo = &apiPlacementTestRepository{Repository: server.repo, store: repository, placements: map[string]minecraftremote.Placement{
		"paper-main": apiLocalPlacement(t, "paper-main", false),
	}}
	path := "/api/v1/modules/minecraft/server-profiles/fabric-secondary/placement/initialize"
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, nil, true,
		"nonce-mc-place-secondary-01", strings.Repeat("initialize-secondary-profile-", 1)))
	var placement minecraftremote.Placement
	if err := json.Unmarshal(response.Body.Bytes(), &placement); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusCreated || placement.ProfileID != "fabric-secondary" ||
		placement.RuntimeState != minecraftremote.RuntimeStopped || len(host.gateCalls) != 0 {
		t.Fatalf("nonselected profile initialization changed the active gate or failed: status=%d placement=%#v gateCalls=%v body=%s", response.Code, placement, host.gateCalls, response.Body.String())
	}
}

func TestMinecraftLocalPlacementGuardRequiresInitialization(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	host := &apiMinecraftControlHost{profileOutput: apiServerProfileOutput(t, "paper-main", "paper-main")}
	server.host = host
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/modules/minecraft/server/start", nil, true, "nonce-mc-placement-missing-01"))
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "minecraft_placement_uninitialized") || host.calls != 1 {
		t.Fatalf("uninitialized profile was not fenced: %d calls=%d %s", response.Code, host.calls, response.Body.String())
	}
}

func TestMinecraftPlacementProfileSwitchRequiresBothProfilesLocal(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	profileJSON := []byte(`{"profileId":"fabric-secondary","name":"Secondary","family":"fabric","minecraftVersion":"1.21.4","softwareVersion":"fabric-loader-0.16.9","javaMajorVersion":21,"memoryMiB":2048,"installState":"ready","active":true,"available":true}`)
	host := &apiMinecraftControlHost{
		profileOutput:   apiServerProfileOutput(t, "paper-main", "paper-main", "fabric-secondary"),
		selectionOutput: profileJSON,
	}
	server.host = host
	useAPITestPlacements(server, repository, apiLocalPlacement(t, "paper-main", false))
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/modules/minecraft/server-profiles/fabric-secondary/select", []byte(`{"confirmProfileId":"fabric-secondary"}`), true,
		"nonce-mc-select-uninitialized-target"))
	if response.Code != http.StatusConflict || host.lastOperation != hostrpc.ListMinecraftProfiles || host.calls != 1 {
		t.Fatalf("profile switch without target local placement was not blocked: status=%d calls=%d op=%s body=%s", response.Code, host.calls, host.lastOperation, response.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		if !strings.Contains(strings.ToLower(err.Error()), "conflict") {
			t.Fatal(err)
		}
	}
}

func TestMinecraftProfileSelectionFromRemoteBindsGateAndRetryRepairsFailure(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "minecraft", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	remote := apiLocalPlacement(t, "paper-main", false)
	remote.ActiveLocation = minecraftremote.LocationRemote
	remote.TargetID = "runner-1"
	remote.RuntimeState = minecraftremote.RuntimeRunning
	target := apiLocalPlacement(t, "fabric-secondary", false)
	target.Revision = 5
	target.Epoch = 3
	if err := minecraftremote.ValidatePlacement(remote); err != nil {
		t.Fatalf("invalid remote source fixture: %v", err)
	}
	if err := minecraftremote.ValidatePlacement(target); err != nil {
		t.Fatalf("invalid target fixture: %v", err)
	}
	targetJSON := []byte(`{"profileId":"fabric-secondary","name":"Secondary","family":"fabric","minecraftVersion":"1.21.4","softwareVersion":"fabric-loader-0.16.9","javaMajorVersion":21,"memoryMiB":2048,"installState":"ready","active":true,"available":true}`)
	host := &apiMinecraftControlHost{
		profileOutput:   apiServerProfileOutput(t, "paper-main", "paper-main", "fabric-secondary"),
		selectionOutput: targetJSON, gateWriteErr: errors.New("gate unavailable"),
	}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	server.repo = &apiPlacementTestRepository{Repository: repository, store: repository, placements: map[string]minecraftremote.Placement{
		"paper-main": remote, "fabric-secondary": target,
	}}
	path := "/api/v1/modules/minecraft/server-profiles/fabric-secondary/select"
	first := httptest.NewRecorder()
	server.Handler().ServeHTTP(first, signedAPIRequest(t, codec, privateKey, http.MethodPost, path,
		[]byte(`{"confirmProfileId":"fabric-secondary"}`), true, "nonce-mc-select-remote-gate-fail"))
	if first.Code != http.StatusServiceUnavailable || !strings.Contains(first.Body.String(), "minecraft_placement_gate_unavailable") ||
		len(host.gateCalls) != 1 || host.gateState.ProfileID != "fabric-secondary" || host.gateState.Revision != target.Revision {
		t.Fatalf("remote-to-local switch did not fail closed on gate write: status=%d calls=%v state=%#v body=%s",
			first.Code, host.gateCalls, host.gateState, first.Body.String())
	}
	// Hearthside has selected the local target even though the first gate write
	// failed. The profile-bound gate rejects starts until this repeat repairs it.
	host.gateWriteErr = nil
	host.profileOutput = apiServerProfileOutput(t, "fabric-secondary", "paper-main", "fabric-secondary")
	retry := httptest.NewRecorder()
	server.Handler().ServeHTTP(retry, signedAPIRequest(t, codec, privateKey, http.MethodPost, path,
		[]byte(`{"confirmProfileId":"fabric-secondary"}`), true, "nonce-mc-select-remote-gate-retry"))
	if retry.Code != http.StatusOK || len(host.gateCalls) != 2 || host.gateCalls[1] != hostrpc.WriteMinecraftPlacementGate ||
		host.gateState.ProfileID != "fabric-secondary" || host.gateState.Revision != target.Revision || host.gateState.Epoch != target.Epoch {
		t.Fatalf("repeat selection did not repair profile-bound gate: status=%d calls=%v state=%#v body=%s",
			retry.Code, host.gateCalls, host.gateState, retry.Body.String())
	}
}
