package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/store"
)

func TestMinecraftClientBackupAndRestoreJobAPI(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	instance := installTestProfile(t, server)
	worker, workerKey := enrollMinecraftInstallWorker(t, repository, "user-1", "minecraft-backup-api")
	backupPath := "/api/v1/minecraft/workers/" + worker.ID + "/instances/" + instance.ID + "/backups"
	body, _ := json.Marshal(minecraftClientBackupRequest{ExpectedUpdatedAt: instance.UpdatedAt})
	key := "minecraft-backup-api-key-001"
	create := func(requestID string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, ownerKey, http.MethodPost, backupPath, body, true,
			requestID, key))
		return response
	}
	created := create("minecraft-backup-api-create-001")
	if created.Code != http.StatusAccepted {
		t.Fatalf("backup create status=%d body=%s", created.Code, created.Body.String())
	}
	var ownerJob struct{ JobID, Type, State string }
	if err := json.Unmarshal(created.Body.Bytes(), &ownerJob); err != nil || ownerJob.JobID == "" || ownerJob.Type != store.MinecraftClientBackupProfile || ownerJob.State != "queued" || strings.Contains(created.Body.String(), `"instance"`) {
		t.Fatalf("owner backup job=%s err=%v", created.Body.String(), err)
	}
	replay := create("minecraft-backup-api-replay-001")
	var replayJob struct {
		JobID string `json:"jobId"`
	}
	if replay.Code != http.StatusOK || json.Unmarshal(replay.Body.Bytes(), &replayJob) != nil || replayJob.JobID != ownerJob.JobID {
		t.Fatalf("backup replay status=%d body=%s", replay.Code, replay.Body.String())
	}
	claimTarget := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/claim"
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost, claimTarget, nil, workerKey, "minecraft-backup-api-claim-001"))
	if claimResponse.Code != http.StatusOK {
		t.Fatalf("backup claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}
	var claim struct {
		JobID, LeaseToken string
		Type              string `json:"type"`
	}
	if err := json.Unmarshal(claimResponse.Body.Bytes(), &claim); err != nil || claim.JobID != ownerJob.JobID || claim.Type != store.MinecraftClientBackupProfile || claim.LeaseToken == "" {
		t.Fatalf("backup claim=%s err=%v", claimResponse.Body.String(), err)
	}
	completedAt := time.Now().UTC().Format(time.RFC3339Nano)
	result := map[string]any{"status": "backed-up", "instanceId": instance.ID, "backupId": "20261118T120000Z-0123456789abcdef",
		"fileCount": 1, "totalBytes": 0, "completedAt": completedAt}
	completion, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": result})
	completeTarget := "/api/v1/worker/" + worker.ID + "/minecraft-jobs/" + ownerJob.JobID + "/complete"
	completeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(completeResponse, signedWorkerJobRequest(t, http.MethodPost, completeTarget, completion, workerKey, "minecraft-backup-api-complete-001"))
	if completeResponse.Code != http.StatusNoContent {
		t.Fatalf("backup completion status=%d body=%s", completeResponse.Code, completeResponse.Body.String())
	}

	restorePath := backupPath + "/" + ownerJob.JobID + "/restore"
	restoreBody, _ := json.Marshal(minecraftClientRestoreRequest{ExpectedUpdatedAt: instance.UpdatedAt})
	restoreKey := "minecraft-restore-api-key-001"
	restoreRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, restorePath, restoreBody, true,
		"minecraft-restore-api-create-001", restoreKey)
	restoreResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(restoreResponse, restoreRequest)
	if restoreResponse.Code != http.StatusAccepted {
		t.Fatalf("restore create status=%d body=%s", restoreResponse.Code, restoreResponse.Body.String())
	}
	var restoreJob struct{ JobID, Type, State string }
	if err := json.Unmarshal(restoreResponse.Body.Bytes(), &restoreJob); err != nil || restoreJob.JobID == "" || restoreJob.Type != store.MinecraftClientRestoreProfile || restoreJob.State != "queued" || strings.Contains(restoreResponse.Body.String(), `"backupId"`) {
		t.Fatalf("owner restore job=%s err=%v", restoreResponse.Body.String(), err)
	}
	restoreReplay := httptest.NewRecorder()
	server.Handler().ServeHTTP(restoreReplay, signedAPIRequest(t, codec, ownerKey, http.MethodPost, restorePath, restoreBody, true,
		"minecraft-restore-api-replay-001", restoreKey))
	var restoreReplayJob struct {
		JobID string `json:"jobId"`
	}
	if restoreReplay.Code != http.StatusOK || json.Unmarshal(restoreReplay.Body.Bytes(), &restoreReplayJob) != nil || restoreReplayJob.JobID != restoreJob.JobID {
		t.Fatalf("restore replay status=%d body=%s", restoreReplay.Code, restoreReplay.Body.String())
	}
	// Worker claim contains the database-pinned backup ID, never a caller value.
	claimResponse = httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost, claimTarget, nil, workerKey, "minecraft-restore-api-claim-001"))
	if claimResponse.Code != http.StatusOK || !strings.Contains(claimResponse.Body.String(), `"backupId":"20261118T120000Z-0123456789abcdef"`) ||
		!strings.Contains(claimResponse.Body.String(), `"sourceBackupJobId":"`+ownerJob.JobID+`"`) {
		t.Fatalf("pinned restore claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}
}

func TestMinecraftClientBackupAPIRequiresAdminAndCSRF(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "")
	defer repository.Close()
	path := "/api/v1/minecraft/workers/worker-test/instances/" + strings.Repeat("1", 32) + "/backups"
	body := []byte(`{"expectedUpdatedAt":"2026-11-18T00:00:00Z"}`)
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, path, body, true, "minecraft-backup-no-admin-001", "minecraft-backup-auth-key-01")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing Admin grant status=%d body=%s", response.Code, response.Body.String())
	}
	serverWithAdmin, adminRepository, adminKey, adminCodec := newTestServer(t, "owner")
	defer adminRepository.Close()
	defer serverWithAdmin.Close()
	instance := installTestProfile(t, serverWithAdmin)
	worker, _ := enrollMinecraftInstallWorker(t, adminRepository, "user-1", "minecraft-backup-auth")
	adminPath := "/api/v1/minecraft/workers/" + worker.ID + "/instances/" + instance.ID + "/backups"
	body, _ = json.Marshal(minecraftClientBackupRequest{ExpectedUpdatedAt: instance.UpdatedAt})
	request = signedAPIRequest(t, adminCodec, adminKey, http.MethodPost, adminPath, body, false, "minecraft-backup-no-csrf-001", "minecraft-backup-auth-key-02")
	response = httptest.NewRecorder()
	serverWithAdmin.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status=%d body=%s", response.Code, response.Body.String())
	}
	badProof := signedAPIRequest(t, adminCodec, adminKey, http.MethodPost, adminPath, body, true, "minecraft-backup-bad-proof-001", "minecraft-backup-auth-key-03")
	badProof.Header.Set("X-HomeOS-Device-Signature", strings.Repeat("A", 88))
	response = httptest.NewRecorder()
	serverWithAdmin.Handler().ServeHTTP(response, badProof)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid device proof status=%d body=%s", response.Code, response.Body.String())
	}
	malformed := signedAPIRequest(t, adminCodec, adminKey, http.MethodPost, adminPath, []byte("{"), true, "minecraft-backup-bad-body-001", "minecraft-backup-auth-key-04")
	response = httptest.NewRecorder()
	serverWithAdmin.Handler().ServeHTTP(response, malformed)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("malformed request status=%d body=%s", response.Code, response.Body.String())
	}
	absentWorkerPath := strings.Replace(adminPath, worker.ID, "missing-worker", 1)
	absentWorker := signedAPIRequest(t, adminCodec, adminKey, http.MethodPost, absentWorkerPath, body, true, "minecraft-backup-missing-worker-001", "minecraft-backup-auth-key-05")
	response = httptest.NewRecorder()
	serverWithAdmin.Handler().ServeHTTP(response, absentWorker)
	if response.Code != http.StatusNotFound {
		t.Fatalf("absent worker status=%d body=%s", response.Code, response.Body.String())
	}
	absentProfilePath := "/api/v1/minecraft/workers/" + worker.ID + "/instances/" + strings.Repeat("9", 32) + "/backups"
	absentProfile := signedAPIRequest(t, adminCodec, adminKey, http.MethodPost, absentProfilePath, body, true, "minecraft-backup-missing-profile-001", "minecraft-backup-auth-key-06")
	response = httptest.NewRecorder()
	serverWithAdmin.Handler().ServeHTTP(response, absentProfile)
	if response.Code != http.StatusNotFound {
		t.Fatalf("absent profile status=%d body=%s", response.Code, response.Body.String())
	}
}
