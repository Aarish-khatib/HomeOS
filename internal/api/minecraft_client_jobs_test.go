package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"homeos/internal/minecraft/profile"
	"homeos/internal/store"
)

func TestMinecraftClientLaunchJobEndToEnd(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	profiles, err := profile.Open(t.TempDir() + "/profiles")
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	instance, err := profiles.Create("Vanilla", "1.21.1", profile.Loader{Kind: profile.LoaderVanilla},
		profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker, workerKey := enrollMinecraftClientWorker(t, repository, "user-1", "minecraft-desktop-e2e")

	createBody, _ := json.Marshal(minecraftClientJobRequest{InstanceID: instance.ID, AccountID: "12345678901234567890",
		SessionMode: "online", ExpectedUpdatedAt: instance.UpdatedAt.In(time.FixedZone("UTC+05:30", 5*60*60+30*60))})
	create := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/minecraft-jobs", createBody,
		true, "nonce-minecraft-client-create-001", "minecraft-client-launch-e2e-001")
	created := httptest.NewRecorder()
	server.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusAccepted {
		t.Fatalf("create = %d %s", created.Code, created.Body.String())
	}
	var ownerJob struct {
		JobID string `json:"jobId"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &ownerJob); err != nil || ownerJob.JobID == "" || ownerJob.State != "queued" || strings.Contains(created.Body.String(), "accountId") {
		t.Fatalf("owner create response = %s, %v", created.Body.String(), err)
	}

	claimTarget := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/claim"
	claimedResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimedResponse, signedWorkerJobRequest(t, http.MethodPost, claimTarget, nil, workerKey,
		"minecraft-client-claim-e2e-0001"))
	if claimedResponse.Code != http.StatusOK {
		t.Fatalf("claim = %d %s", claimedResponse.Code, claimedResponse.Body.String())
	}
	var claim struct {
		JobID      string          `json:"jobId"`
		Type       string          `json:"type"`
		LeaseToken string          `json:"leaseToken"`
		Input      json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(claimedResponse.Body.Bytes(), &claim); err != nil || claim.JobID != ownerJob.JobID ||
		claim.Type != store.MinecraftClientLaunchExisting || len(claim.LeaseToken) != 43 || !strings.Contains(string(claim.Input), instance.ID) {
		t.Fatalf("claim payload = %s, %v", claimedResponse.Body.String(), err)
	}

	result, _ := json.Marshal(map[string]string{"status": "started", "instanceId": instance.ID,
		"sessionMode": "online", "startedAt": time.Now().UTC().Format(time.RFC3339Nano)})
	completeBody, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": json.RawMessage(result)})
	completeTarget := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/" + ownerJob.JobID + "/complete"
	completed := httptest.NewRecorder()
	server.Handler().ServeHTTP(completed, signedWorkerJobRequest(t, http.MethodPost, completeTarget, completeBody, workerKey,
		"minecraft-client-complete-e2e-001"))
	if completed.Code != http.StatusNoContent {
		t.Fatalf("complete = %d %s", completed.Code, completed.Body.String())
	}

	getTarget := "/api/v1/workers/" + worker.ID + "/minecraft-jobs/" + ownerJob.JobID
	get := signedAPIRequest(t, codec, ownerKey, http.MethodGet, getTarget, nil, false, "nonce-minecraft-client-read-001")
	status := httptest.NewRecorder()
	server.Handler().ServeHTTP(status, get)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"state":"succeeded"`) ||
		!strings.Contains(status.Body.String(), `"status":"started"`) || strings.Contains(status.Body.String(), claim.LeaseToken) {
		t.Fatalf("status = %d %s", status.Code, status.Body.String())
	}
}

func TestMinecraftClientDesktopAgentAgainstCoordinator(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("the native desktop smoke is qualified only on Linux x86-64")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is unavailable for the desktop agent smoke")
	}
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	profiles, err := profile.Open(filepath.Join(t.TempDir(), "profiles"))
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	instance, err := profiles.Create("Desktop smoke", "1.21.1", profile.Loader{Kind: profile.LoaderVanilla},
		profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	workerID := strings.Repeat("a", 32)
	worker, workerKey := enrollMinecraftClientWorker(t, repository, "user-1", workerID)
	createBody, _ := json.Marshal(minecraftClientJobRequest{InstanceID: instance.ID, AccountID: "12345678901234567890",
		SessionMode: "offline", ExpectedUpdatedAt: instance.UpdatedAt})
	create := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/minecraft-jobs", createBody,
		true, "minecraft-desktop-smoke-create-001", "minecraft-desktop-smoke-idempotency")
	created := httptest.NewRecorder()
	server.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusAccepted {
		t.Fatalf("create = %d %s", created.Code, created.Body.String())
	}
	var ownerJob struct {
		JobID string `json:"jobId"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &ownerJob); err != nil || ownerJob.JobID == "" {
		t.Fatalf("create response = %s, %v", created.Body.String(), err)
	}
	coordinator := httptest.NewServer(server.Handler())
	defer coordinator.Close()

	clientDir := filepath.Join("..", "..", "minecraft", "client-engine")
	if _, err := os.Stat(filepath.Join(clientDir, "dist", "desktop-job-client.js")); err != nil {
		t.Skipf("desktop engine production output is not built; run pnpm build first: %v", err)
	}
	stateDirectory := filepath.Join(t.TempDir(), "agent-state")
	if err := os.Mkdir(stateDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	claimFile := filepath.Join(t.TempDir(), "claim.json")
	completionFile := filepath.Join(t.TempDir(), "completion.json")
	spawnMarker := filepath.Join(t.TempDir(), "java-stub-spawns.txt")
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(workerKey)
	if err != nil {
		t.Fatal(err)
	}
	config := struct {
		Coordinator     string `json:"coordinator"`
		WorkerID        string `json:"workerId"`
		PrivateKeyPKCS8 string `json:"privateKeyPKCS8"`
		StateDirectory  string `json:"stateDirectory"`
		ClaimFile       string `json:"claimFile"`
		CompletionFile  string `json:"completionFile"`
		SpawnMarker     string `json:"spawnMarker"`
		Phase           string `json:"phase"`
	}{Coordinator: coordinator.URL, WorkerID: worker.ID, PrivateKeyPKCS8: base64.StdEncoding.EncodeToString(privateKeyDER),
		StateDirectory: stateDirectory, ClaimFile: claimFile, CompletionFile: completionFile, SpawnMarker: spawnMarker, Phase: "first"}
	configPath := filepath.Join(t.TempDir(), "desktop-smoke.json")
	runAgent := func(phase string) {
		t.Helper()
		config.Phase = phase
		data, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(configPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, node, filepath.Join("test", "minecraft-job-smoke.mjs"))
		cmd.Dir = clientDir
		cmd.Env = append(os.Environ(), "HOMEOS_MINECRAFT_SMOKE_CONFIG="+configPath)
		output, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatalf("desktop agent smoke %s timed out: %s", phase, output)
		}
		if err != nil {
			t.Fatalf("desktop agent smoke %s failed: %v\n%s", phase, err, output)
		}
	}
	runAgent("first")
	spawned, err := os.ReadFile(spawnMarker)
	if err != nil || string(spawned) != "spawned\n" {
		t.Fatalf("Java stub spawn marker = %q, %v", spawned, err)
	}
	claimJSON, err := os.ReadFile(claimFile)
	if err != nil {
		t.Fatal(err)
	}
	var claim struct{ JobID, LeaseToken string }
	if err := json.Unmarshal(claimJSON, &claim); err != nil || claim.JobID != ownerJob.JobID || claim.LeaseToken == "" {
		t.Fatalf("captured claim = %s, %v", claimJSON, err)
	}
	completionBody, err := os.ReadFile(completionFile)
	if err != nil {
		t.Fatal(err)
	}
	runAgent("replay")
	spawned, err = os.ReadFile(spawnMarker)
	if err != nil || string(spawned) != "spawned\n" {
		t.Fatalf("worker relaunched the same job after success: marker=%q err=%v", spawned, err)
	}
	completeTarget := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/" + ownerJob.JobID + "/complete"
	replayed := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayed, signedWorkerJobRequest(t, http.MethodPost, completeTarget, completionBody, workerKey,
		"minecraft-desktop-smoke-complete-replay"))
	if replayed.Code != http.StatusConflict {
		t.Fatalf("replayed completion = %d %s", replayed.Code, replayed.Body.String())
	}
	statusRequest := signedAPIRequest(t, codec, ownerKey, http.MethodGet, "/api/v1/workers/"+worker.ID+"/minecraft-jobs/"+ownerJob.JobID,
		nil, false, "minecraft-desktop-smoke-read-001")
	status := httptest.NewRecorder()
	server.Handler().ServeHTTP(status, statusRequest)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"state":"succeeded"`) || !strings.Contains(status.Body.String(), `"status":"started"`) {
		t.Fatalf("owner-visible job status = %d %s", status.Code, status.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	completionAudits := 0
	for _, event := range events {
		if event.Action == "minecraft.client.job.complete" && event.Target == ownerJob.JobID {
			completionAudits++
		}
	}
	if completionAudits != 1 {
		t.Fatalf("completion audit count = %d, want 1", completionAudits)
	}
}

func TestMinecraftClientInstallProgressIsWorkerAuthenticatedAndOwnerVisible(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	profiles, err := profile.Open(t.TempDir() + "/profiles")
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	instance, err := profiles.Create("Progress install", "1.21.1", profile.Loader{Kind: profile.LoaderVanilla},
		profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker, workerKey := enrollMinecraftClientWorker(t, repository, "user-1", "minecraft-progress-e2e")
	createBody, _ := json.Marshal(minecraftClientInstallRequest{InstanceID: instance.ID, ExpectedUpdatedAt: instance.UpdatedAt})
	create := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/minecraft-installs", createBody,
		true, "nonce-minecraft-progress-create", "minecraft-progress-create-idem-001")
	created := httptest.NewRecorder()
	server.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusAccepted {
		t.Fatalf("create = %d %s", created.Code, created.Body.String())
	}
	var ownerJob struct {
		JobID string `json:"jobId"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &ownerJob); err != nil || ownerJob.JobID == "" {
		t.Fatalf("created job = %s err=%v", created.Body.String(), err)
	}
	claimTarget := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/claim"
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost, claimTarget, nil, workerKey, "minecraft-progress-claim-0001"))
	if claimResponse.Code != http.StatusOK {
		t.Fatalf("claim = %d %s", claimResponse.Code, claimResponse.Body.String())
	}
	var claim struct {
		LeaseToken string `json:"leaseToken"`
	}
	if err := json.Unmarshal(claimResponse.Body.Bytes(), &claim); err != nil || claim.LeaseToken == "" {
		t.Fatalf("claim body = %s err=%v", claimResponse.Body.String(), err)
	}
	completedFiles, totalFiles := int64(2), int64(8)
	completedBytes, totalBytes := int64(2048), int64(8192)
	progressBody, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "progress": store.MinecraftClientJobProgress{
		Phase: "downloading", CompletedFiles: &completedFiles, TotalFiles: &totalFiles, CompletedBytes: &completedBytes, TotalBytes: &totalBytes}})
	progressTarget := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/" + ownerJob.JobID + "/progress"
	progressResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(progressResponse, signedWorkerJobRequest(t, http.MethodPost, progressTarget, progressBody, workerKey, "minecraft-progress-report-0001"))
	if progressResponse.Code != http.StatusNoContent {
		t.Fatalf("progress = %d %s", progressResponse.Code, progressResponse.Body.String())
	}
	getTarget := "/api/v1/workers/" + worker.ID + "/minecraft-jobs/" + ownerJob.JobID
	statusRequest := signedAPIRequest(t, codec, ownerKey, http.MethodGet, getTarget, nil, false, "nonce-minecraft-progress-read")
	status := httptest.NewRecorder()
	server.Handler().ServeHTTP(status, statusRequest)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"phase":"downloading"`) ||
		!strings.Contains(status.Body.String(), `"completedFiles":2`) || !strings.Contains(status.Body.String(), `"updatedAt"`) || strings.Contains(status.Body.String(), claim.LeaseToken) {
		t.Fatalf("owner status = %d %s", status.Code, status.Body.String())
	}
	invalidBody, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "progress": map[string]any{
		"phase": "downloading", "completedFiles": 9, "totalFiles": 8}})
	invalid := httptest.NewRecorder()
	server.Handler().ServeHTTP(invalid, signedWorkerJobRequest(t, http.MethodPost, progressTarget, invalidBody, workerKey, "minecraft-progress-invalid-0001"))
	if invalid.Code != http.StatusConflict {
		t.Fatalf("invalid progress = %d %s", invalid.Code, invalid.Body.String())
	}
	replayed := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayed, signedWorkerJobRequest(t, http.MethodPost, progressTarget, progressBody, workerKey, "minecraft-progress-report-0001"))
	if replayed.Code != http.StatusUnauthorized {
		t.Fatalf("replayed proof = %d %s", replayed.Code, replayed.Body.String())
	}
}

func TestMinecraftClientSessionControlRequiresCompletedLaunchAndIsIdempotent(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	profiles, err := profile.Open(t.TempDir() + "/profiles")
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	instance, err := profiles.Create("Session control", "1.21.1", profile.Loader{Kind: profile.LoaderVanilla},
		profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker, workerKey := enrollMinecraftClientWorker(t, repository, "user-1", "minecraft-session-control")
	launchBody, _ := json.Marshal(minecraftClientJobRequest{InstanceID: instance.ID, AccountID: "123456789", SessionMode: "online", ExpectedUpdatedAt: instance.UpdatedAt})
	launchRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/minecraft-jobs",
		launchBody, true, "nonce-mc-session-launch-create", "minecraft-session-launch-create-001")
	launchResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(launchResponse, launchRequest)
	if launchResponse.Code != http.StatusAccepted {
		t.Fatalf("launch create status=%d body=%s", launchResponse.Code, launchResponse.Body.String())
	}
	var launch struct {
		JobID string `json:"jobId"`
	}
	if err := json.Unmarshal(launchResponse.Body.Bytes(), &launch); err != nil || launch.JobID == "" {
		t.Fatalf("launch create body=%s err=%v", launchResponse.Body.String(), err)
	}
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost,
		"/api/v1/worker/"+worker.ID+"/minecraft-jobs/claim", nil, workerKey, "minecraft-session-launch-claim"))
	if claimResponse.Code != http.StatusOK {
		t.Fatalf("launch claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}
	var claim struct {
		LeaseToken string `json:"leaseToken"`
	}
	if err := json.Unmarshal(claimResponse.Body.Bytes(), &claim); err != nil || claim.LeaseToken == "" {
		t.Fatalf("launch claim body=%s err=%v", claimResponse.Body.String(), err)
	}
	started, _ := json.Marshal(map[string]string{"status": "started", "instanceId": instance.ID, "sessionMode": "online", "startedAt": time.Now().UTC().Format(time.RFC3339Nano)})
	completeBody, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": json.RawMessage(started)})
	completeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(completeResponse, signedWorkerJobRequest(t, http.MethodPost,
		"/api/v1/worker/"+worker.ID+"/minecraft-jobs/"+launch.JobID+"/complete", completeBody, workerKey, "minecraft-session-launch-complete"))
	if completeResponse.Code != http.StatusNoContent {
		t.Fatalf("launch complete status=%d body=%s", completeResponse.Code, completeResponse.Body.String())
	}

	statusTarget := "/api/v1/workers/" + worker.ID + "/minecraft-sessions/" + launch.JobID + "/status"
	statusRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, statusTarget, nil, true,
		"nonce-mc-session-status-create", "minecraft-session-status-idem-001")
	statusResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(statusResponse, statusRequest)
	if statusResponse.Code != http.StatusAccepted || strings.Contains(statusResponse.Body.String(), `"input"`) ||
		strings.Contains(statusResponse.Body.String(), "targetLaunchJobId") || strings.Contains(statusResponse.Body.String(), `"pid"`) {
		t.Fatalf("status job response=%d %s", statusResponse.Code, statusResponse.Body.String())
	}
	var statusJob struct {
		JobID string `json:"jobId"`
		Type  string `json:"type"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(statusResponse.Body.Bytes(), &statusJob); err != nil || statusJob.JobID == "" || statusJob.Type != store.MinecraftClientStatusSession || statusJob.State != "queued" {
		t.Fatalf("status job=%s err=%v", statusResponse.Body.String(), err)
	}
	statusReplay := httptest.NewRecorder()
	server.Handler().ServeHTTP(statusReplay, signedAPIRequest(t, codec, ownerKey, http.MethodPost, statusTarget, nil, true,
		"nonce-mc-session-status-replay", "minecraft-session-status-idem-001"))
	var replay struct {
		JobID string `json:"jobId"`
	}
	if statusReplay.Code != http.StatusOK || json.Unmarshal(statusReplay.Body.Bytes(), &replay) != nil || replay.JobID != statusJob.JobID {
		t.Fatalf("status replay=%d %s", statusReplay.Code, statusReplay.Body.String())
	}
	stopTarget := "/api/v1/workers/" + worker.ID + "/minecraft-sessions/" + launch.JobID + "/stop"
	stopResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(stopResponse, signedAPIRequest(t, codec, ownerKey, http.MethodPost, stopTarget, nil, true,
		"nonce-mc-session-stop-create", "minecraft-session-stop-idem-001"))
	if stopResponse.Code != http.StatusAccepted || !strings.Contains(stopResponse.Body.String(), store.MinecraftClientStopSession) {
		t.Fatalf("stop job response=%d %s", stopResponse.Code, stopResponse.Body.String())
	}
	typeConflict := httptest.NewRecorder()
	server.Handler().ServeHTTP(typeConflict, signedAPIRequest(t, codec, ownerKey, http.MethodPost, stopTarget, nil, true,
		"nonce-mc-session-type-conflict", "minecraft-session-status-idem-001"))
	if typeConflict.Code != http.StatusConflict {
		t.Fatalf("different operation replay status=%d body=%s", typeConflict.Code, typeConflict.Body.String())
	}
	wrongWorker := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongWorker, signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/workers/other-minecraft-worker/minecraft-sessions/"+launch.JobID+"/status", nil, true,
		"nonce-mc-session-wrong-worker", "minecraft-session-wrong-worker-key"))
	if wrongWorker.Code != http.StatusNotFound {
		t.Fatalf("wrong worker status=%d body=%s", wrongWorker.Code, wrongWorker.Body.String())
	}
	wrongLaunch := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongLaunch, signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/workers/"+worker.ID+"/minecraft-sessions/"+strings.Repeat("a", 32)+"/status", nil, true,
		"nonce-mc-session-wrong-launch", "minecraft-session-wrong-launch-key"))
	if wrongLaunch.Code != http.StatusNotFound {
		t.Fatalf("unknown launch status=%d body=%s", wrongLaunch.Code, wrongLaunch.Body.String())
	}
	nonEmpty := httptest.NewRecorder()
	server.Handler().ServeHTTP(nonEmpty, signedAPIRequest(t, codec, ownerKey, http.MethodPost, statusTarget, []byte(`{"instanceId":"retarget"}`), true,
		"nonce-mc-session-nonempty", "minecraft-session-nonempty-key"))
	if nonEmpty.Code != http.StatusBadRequest {
		t.Fatalf("non-empty body status=%d body=%s", nonEmpty.Code, nonEmpty.Body.String())
	}
}

func TestMinecraftClientSessionControlRequiresAdminAndCSRF(t *testing.T) {
	viewerServer, viewerRepository, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepository.Close()
	viewerRequest := signedAPIRequest(t, viewerCodec, viewerKey, http.MethodPost,
		"/api/v1/workers/fake-worker/minecraft-sessions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/status", nil, true,
		"nonce-mc-session-viewer", "minecraft-session-viewer-idem-001")
	viewerResponse := httptest.NewRecorder()
	viewerServer.Handler().ServeHTTP(viewerResponse, viewerRequest)
	if viewerResponse.Code != http.StatusForbidden {
		t.Fatalf("viewer session control status=%d body=%s", viewerResponse.Code, viewerResponse.Body.String())
	}

	ownerServer, ownerRepository, ownerKey, ownerCodec := newTestServer(t, "owner")
	defer ownerRepository.Close()
	request := signedAPIRequest(t, ownerCodec, ownerKey, http.MethodPost,
		"/api/v1/workers/fake-worker/minecraft-sessions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/status", nil, false,
		"nonce-mc-session-no-csrf", "minecraft-session-no-csrf-idem-001")
	response := httptest.NewRecorder()
	ownerServer.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status=%d body=%s", response.Code, response.Body.String())
	}
}

func enrollMinecraftClientWorker(t *testing.T, repository *store.Store, ownerSubject, workerID string) (store.Worker, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	code := "minecraft-client-pairing-" + workerID
	hashBytes := sha256.Sum256([]byte(code))
	hash := hex.EncodeToString(hashBytes[:])
	if err := repository.CreateWorkerPairing(context.Background(), ownerSubject, workerID, hash, time.Now().Add(store.WorkerPairingLifetime),
		store.AuditEvent{RequestID: "mc-pair-issue-" + workerID, ActorSubject: ownerSubject, Action: "worker.pairing.issue", Target: workerID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	worker, err := repository.RedeemWorkerPairing(context.Background(), hash, store.Worker{ID: workerID,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), Label: "Minecraft desktop", Platform: "linux",
		Capabilities: []string{"minecraft.client"}}, store.AuditEvent{RequestID: "mc-pair-redeem-" + workerID, DeviceID: workerID,
		Action: "worker.pairing.redeem", Target: workerID, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	return worker, privateKey
}
