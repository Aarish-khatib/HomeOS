package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/minecraft/profile"
	"homeos/internal/store"
)

func TestMinecraftClientInstallJobCreationAndClaim(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	instance := installTestProfile(t, server)
	worker, workerKey := enrollMinecraftInstallWorker(t, repository, "user-1", "minecraft-install-e2e")

	requestID := "nonce-minecraft-install-create-001"
	response := createMinecraftInstallRequest(t, server, codec, ownerKey, worker.ID, instance, requestID, "minecraft-install-create-e2e-001")
	if response.Code != http.StatusAccepted {
		t.Fatalf("install create status=%d body=%s", response.Code, response.Body.String())
	}
	var ownerJob struct {
		JobID string `json:"jobId"`
		Type  string `json:"type"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &ownerJob); err != nil || ownerJob.JobID == "" ||
		ownerJob.Type != store.MinecraftClientInstallProfile || ownerJob.State != "queued" || strings.Contains(response.Body.String(), `"instance"`) {
		t.Fatalf("owner install summary=%s err=%v", response.Body.String(), err)
	}

	claimTarget := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/claim"
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost, claimTarget, nil, workerKey,
		"minecraft-install-claim-e2e-001"))
	if claimResponse.Code != http.StatusOK {
		t.Fatalf("install claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}
	var claim struct {
		JobID      string          `json:"jobId"`
		Type       string          `json:"type"`
		LeaseToken string          `json:"leaseToken"`
		Input      json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(claimResponse.Body.Bytes(), &claim); err != nil || claim.JobID != ownerJob.JobID ||
		claim.Type != store.MinecraftClientInstallProfile || len(claim.LeaseToken) != 43 ||
		!strings.Contains(string(claim.Input), instance.ID) || strings.Contains(string(claim.Input), "accountId") {
		t.Fatalf("install claim=%s err=%v", claimResponse.Body.String(), err)
	}

	// An identical owner retry returns the same durable job without duplicating work.
	replay := createMinecraftInstallRequest(t, server, codec, ownerKey, worker.ID, instance,
		"nonce-minecraft-install-create-replay-01", "minecraft-install-create-e2e-001")
	if replay.Code != http.StatusOK {
		t.Fatalf("idempotent install replay status=%d body=%s", replay.Code, replay.Body.String())
	}
	var replayJob struct {
		JobID string `json:"jobId"`
	}
	if err := json.Unmarshal(replay.Body.Bytes(), &replayJob); err != nil || replayJob.JobID != ownerJob.JobID {
		t.Fatalf("install replay=%s err=%v", replay.Body.String(), err)
	}
}

func TestMinecraftJavaProvisionJobCreationClaimAndManagedOnly(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	profiles, err := profile.Open(t.TempDir() + "/profiles")
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	instance, err := profiles.Create("Managed Java", "1.21.4", profile.Loader{Kind: profile.LoaderVanilla},
		profile.Java{MajorVersion: 21, Source: profile.RuntimeManaged, HomePath: "runtime/java-21"}, profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker, workerKey := enrollMinecraftInstallWorker(t, repository, "user-1", "minecraft-java-provision-e2e")
	path := "/api/v1/workers/" + worker.ID + "/minecraft-java-provisions"
	body, _ := json.Marshal(minecraftClientInstallRequest{InstanceID: instance.ID, ExpectedUpdatedAt: instance.UpdatedAt})
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, path, body, true,
		"nonce-minecraft-java-provision-create-01", "minecraft-java-provision-key-001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("Java provision create status=%d body=%s", response.Code, response.Body.String())
	}
	var ownerJob struct {
		JobID string `json:"jobId"`
		Type  string `json:"type"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &ownerJob); err != nil || ownerJob.JobID == "" || ownerJob.Type != store.MinecraftClientProvisionJava ||
		ownerJob.State != "queued" || strings.Contains(response.Body.String(), `"instance"`) {
		t.Fatalf("Java provision summary=%s err=%v", response.Body.String(), err)
	}
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost,
		"/api/v1/worker/"+worker.ID+"/minecraft-jobs/claim", nil, workerKey, "minecraft-java-provision-claim-01"))
	if claimResponse.Code != http.StatusOK {
		t.Fatalf("Java provision claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}
	var claim struct {
		JobID string `json:"jobId"`
		Type  string `json:"type"`
		Input struct {
			InstanceID string           `json:"instanceId"`
			Instance   profile.Instance `json:"instance"`
		} `json:"input"`
	}
	if err := json.Unmarshal(claimResponse.Body.Bytes(), &claim); err != nil || claim.JobID != ownerJob.JobID || claim.Type != store.MinecraftClientProvisionJava ||
		claim.Input.InstanceID != instance.ID || claim.Input.Instance.Java.Source != profile.RuntimeManaged || claim.Input.Instance.Paths.Runtime != "runtime/java-21" {
		t.Fatalf("Java provision claim=%s err=%v", claimResponse.Body.String(), err)
	}

	systemInstance, err := profiles.Create("System Java", "1.21.4", profile.Loader{Kind: profile.LoaderVanilla},
		profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	systemBody, _ := json.Marshal(minecraftClientInstallRequest{InstanceID: systemInstance.ID, ExpectedUpdatedAt: systemInstance.UpdatedAt})
	systemRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, path, systemBody, true,
		"nonce-minecraft-java-provision-system", "minecraft-java-provision-system-001")
	systemResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(systemResponse, systemRequest)
	if systemResponse.Code != http.StatusConflict || !strings.Contains(systemResponse.Body.String(), "minecraft_java_not_managed") {
		t.Fatalf("system Java provision status=%d body=%s", systemResponse.Code, systemResponse.Body.String())
	}
}

func TestMinecraftClientInstallRejectsViewerAndStaleRevision(t *testing.T) {
	viewerServer, viewerRepository, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepository.Close()
	viewerBody, _ := json.Marshal(minecraftClientInstallRequest{InstanceID: strings.Repeat("a", 32), ExpectedUpdatedAt: time.Now().UTC()})
	viewerRequest := signedAPIRequest(t, viewerCodec, viewerKey, http.MethodPost, "/api/v1/workers/fake-worker/minecraft-installs",
		viewerBody, true, "nonce-minecraft-install-viewer-01", "minecraft-install-viewer-key-001")
	viewerResponse := httptest.NewRecorder()
	viewerServer.Handler().ServeHTTP(viewerResponse, viewerRequest)
	if viewerResponse.Code != http.StatusForbidden {
		t.Fatalf("viewer status=%d body=%s", viewerResponse.Code, viewerResponse.Body.String())
	}

	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	instance := installTestProfile(t, server)
	worker, _ := enrollMinecraftInstallWorker(t, repository, "user-1", "minecraft-install-stale")
	instance.UpdatedAt = instance.UpdatedAt.Add(-time.Minute)
	body, _ := json.Marshal(minecraftClientInstallRequest{InstanceID: instance.ID, ExpectedUpdatedAt: instance.UpdatedAt})
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/minecraft-installs",
		body, true, "nonce-minecraft-install-stale-001", "minecraft-install-stale-key-001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusConflict || strings.Contains(response.Body.String(), `"jobId"`) {
		t.Fatalf("stale revision status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestMinecraftClientLeaseRenewalRequiresSignedLiveLease(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	instance := installTestProfile(t, server)
	worker, workerKey := enrollMinecraftInstallWorker(t, repository, "user-1", "minecraft-install-renew")
	created := createMinecraftInstallRequest(t, server, codec, ownerKey, worker.ID, instance,
		"nonce-minecraft-renew-create-001", "minecraft-install-renew-key-001")
	if created.Code != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var job struct {
		JobID string `json:"jobId"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &job); err != nil || job.JobID == "" {
		t.Fatalf("create body=%s err=%v", created.Body.String(), err)
	}
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost,
		"/api/v1/worker/"+worker.ID+"/minecraft-jobs/claim", nil, workerKey, "minecraft-renew-claim-000001"))
	if claimResponse.Code != http.StatusOK {
		t.Fatalf("claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}
	var claim struct {
		LeaseToken string `json:"leaseToken"`
	}
	if err := json.Unmarshal(claimResponse.Body.Bytes(), &claim); err != nil || claim.LeaseToken == "" {
		t.Fatalf("claim body=%s err=%v", claimResponse.Body.String(), err)
	}

	target := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/" + job.JobID + "/lease"
	body, _ := json.Marshal(map[string]string{"leaseToken": claim.LeaseToken})
	malformedBody, _ := json.Marshal(map[string]string{"leaseToken": "not-a-canonical-32-byte-token"})
	malformed := httptest.NewRecorder()
	server.Handler().ServeHTTP(malformed, signedWorkerJobRequest(t, http.MethodPost, target, malformedBody, workerKey,
		"minecraft-install-renew-malformed-01"))
	if malformed.Code != http.StatusBadRequest {
		t.Fatalf("malformed lease token status=%d body=%s", malformed.Code, malformed.Body.String())
	}
	extraFieldBody := []byte(`{"leaseToken":"` + claim.LeaseToken + `","extra":true}`)
	extraField := httptest.NewRecorder()
	server.Handler().ServeHTTP(extraField, signedWorkerJobRequest(t, http.MethodPost, target, extraFieldBody, workerKey,
		"minecraft-install-renew-extra-field-01"))
	if extraField.Code != http.StatusBadRequest {
		t.Fatalf("extra lease field status=%d body=%s", extraField.Code, extraField.Body.String())
	}
	renewRequestID := "minecraft-install-renew-proof-001"
	valid := httptest.NewRecorder()
	server.Handler().ServeHTTP(valid, signedWorkerJobRequest(t, http.MethodPost, target, body, workerKey, renewRequestID))
	if valid.Code != http.StatusOK {
		t.Fatalf("renew status=%d body=%s", valid.Code, valid.Body.String())
	}
	var renewed map[string]json.RawMessage
	if err := json.Unmarshal(valid.Body.Bytes(), &renewed); err != nil || len(renewed) != 2 || len(renewed["leaseExpiresAt"]) == 0 || string(renewed["cancelRequested"]) != "false" {
		t.Fatalf("renew response=%s err=%v", valid.Body.String(), err)
	}

	cancelPath := "/api/v1/workers/" + worker.ID + "/minecraft-jobs/" + job.JobID + "/cancel"
	cancelRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, cancelPath, nil, true,
		"nonce-minecraft-install-cancel-owner")
	cancelResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(cancelResponse, cancelRequest)
	var cancelState struct {
		JobID string `json:"jobId"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(cancelResponse.Body.Bytes(), &cancelState); err != nil || cancelResponse.Code != http.StatusOK ||
		cancelState.JobID != job.JobID || cancelState.State != "cancel-requested" {
		t.Fatalf("cancel response status=%d body=%s err=%v", cancelResponse.Code, cancelResponse.Body.String(), err)
	}
	if strings.Contains(cancelResponse.Body.String(), claim.LeaseToken) {
		t.Fatal("cancellation response exposed the worker lease token")
	}
	retryRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, cancelPath, nil, true,
		"nonce-minecraft-install-cancel-owner-retry")
	retryResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(retryResponse, retryRequest)
	if retryResponse.Code != http.StatusOK || !strings.Contains(retryResponse.Body.String(), `"state":"cancel-requested"`) || strings.Contains(retryResponse.Body.String(), claim.LeaseToken) {
		t.Fatalf("repeat cancel status=%d body=%s", retryResponse.Code, retryResponse.Body.String())
	}
	cancelRenewal := httptest.NewRecorder()
	server.Handler().ServeHTTP(cancelRenewal, signedWorkerJobRequest(t, http.MethodPost, target, body, workerKey,
		"minecraft-install-renew-cancel-proof"))
	var cancelRenewed struct {
		LeaseExpiresAt  time.Time `json:"leaseExpiresAt"`
		CancelRequested bool      `json:"cancelRequested"`
	}
	var normalExpiry time.Time
	if err := json.Unmarshal(renewed["leaseExpiresAt"], &normalExpiry); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(cancelRenewal.Body.Bytes(), &cancelRenewed); err != nil || cancelRenewal.Code != http.StatusOK ||
		!cancelRenewed.CancelRequested || !cancelRenewed.LeaseExpiresAt.Equal(normalExpiry) {
		t.Fatalf("cancel renewal status=%d body=%s err=%v", cancelRenewal.Code, cancelRenewal.Body.String(), err)
	}
	completionBody, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken,
		"result": map[string]string{"status": "cancelled", "instanceId": instance.ID}})
	completion := httptest.NewRecorder()
	server.Handler().ServeHTTP(completion, signedWorkerJobRequest(t, http.MethodPost,
		"/api/v1/worker/"+worker.ID+"/minecraft-jobs/"+job.JobID+"/complete", completionBody, workerKey,
		"minecraft-install-cancel-complete"))
	if completion.Code != http.StatusNoContent {
		t.Fatalf("cancel completion status=%d body=%s", completion.Code, completion.Body.String())
	}
	statusPath := "/api/v1/workers/" + worker.ID + "/minecraft-jobs/" + job.JobID
	statusRequest := signedAPIRequest(t, codec, ownerKey, http.MethodGet, statusPath, nil, false,
		"nonce-minecraft-install-cancel-status")
	status := httptest.NewRecorder()
	server.Handler().ServeHTTP(status, statusRequest)
	var statusJob struct {
		State           string `json:"state"`
		CancelRequested bool   `json:"cancelRequested"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &statusJob); err != nil || status.Code != http.StatusOK ||
		statusJob.State != "cancelled" || !statusJob.CancelRequested {
		t.Fatalf("cancel status=%d body=%s err=%v", status.Code, status.Body.String(), err)
	}

	replay := httptest.NewRecorder()
	server.Handler().ServeHTTP(replay, signedWorkerJobRequest(t, http.MethodPost, target, body, workerKey, renewRequestID))
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("renew proof replay status=%d body=%s", replay.Code, replay.Body.String())
	}

	wrongTokenBody, _ := json.Marshal(map[string]string{"leaseToken": base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
	wrongToken := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongToken, signedWorkerJobRequest(t, http.MethodPost, target, wrongTokenBody, workerKey,
		"minecraft-install-renew-wrongtoken-01"))
	if wrongToken.Code != http.StatusConflict {
		t.Fatalf("wrong lease token status=%d body=%s", wrongToken.Code, wrongToken.Body.String())
	}

	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badProof := httptest.NewRecorder()
	server.Handler().ServeHTTP(badProof, signedWorkerJobRequest(t, http.MethodPost, target, body, wrongKey,
		"minecraft-install-renew-badsig-001"))
	if badProof.Code != http.StatusUnauthorized {
		t.Fatalf("bad proof status=%d body=%s", badProof.Code, badProof.Body.String())
	}
}

func installTestProfile(t *testing.T, server *Server) profile.Instance {
	t.Helper()
	profiles, err := profile.Open(t.TempDir() + "/profiles")
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftProfiles = profiles
	instance, err := profiles.Create("Install me", "1.21.1", profile.Loader{Kind: profile.LoaderVanilla},
		profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}, profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return instance
}

func createMinecraftInstallRequest(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey,
	workerID string, instance profile.Instance, requestID, idempotencyKey string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(minecraftClientInstallRequest{InstanceID: instance.ID, ExpectedUpdatedAt: instance.UpdatedAt})
	if err != nil {
		t.Fatal(err)
	}
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+workerID+"/minecraft-installs",
		body, true, requestID, idempotencyKey)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}

func enrollMinecraftInstallWorker(t *testing.T, repository *store.Store, ownerSubject, workerID string) (store.Worker, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	code := "minecraft-install-pairing-" + workerID
	hashBytes := sha256.Sum256([]byte(code))
	hash := hex.EncodeToString(hashBytes[:])
	if err := repository.CreateWorkerPairing(context.Background(), ownerSubject, workerID, hash,
		time.Now().Add(store.WorkerPairingLifetime), store.AuditEvent{RequestID: "mc-install-pair-issue-" + workerID,
			ActorSubject: ownerSubject, Action: "worker.pairing.issue", Target: workerID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	worker, err := repository.RedeemWorkerPairing(context.Background(), hash, store.Worker{ID: workerID,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), Label: "Minecraft desktop", Platform: "linux",
		Capabilities: []string{"minecraft.client"}}, store.AuditEvent{RequestID: "mc-install-pair-redeem-" + workerID,
		DeviceID: workerID, Action: "worker.pairing.redeem", Target: workerID, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	return worker, privateKey
}
