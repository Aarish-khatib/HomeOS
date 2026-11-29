package api

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/store"
	"homeos/internal/workeragent"
	"homeos/internal/workerjob"
)

func TestWorkerJobEndToEndAndOwnerResponseDoesNotRevealInput(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	worker, workerKey := pairLinuxWorkerAgent(t, server, repository, ownerKey, codec, "word-count-worker")
	text := "Hello, HomeOS!\nनमस्ते 🌍"
	jobID := createWorkerJobViaAPI(t, server, codec, ownerKey, worker.ID, text, "nonce-job-create-e2e-0000001")

	claimTarget := workerJobsClaimTarget(worker.ID)
	claimRequest := signedWorkerJobRequest(t, http.MethodPost, claimTarget, nil, workerKey, "worker-job-claim-e2e-000001")
	claimedResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimedResult, claimRequest)
	if claimedResult.Code != http.StatusOK {
		t.Fatalf("claim status=%d body=%s", claimedResult.Code, claimedResult.Body.String())
	}
	var claimed struct {
		JobID      string `json:"jobId"`
		Type       string `json:"type"`
		Text       string `json:"text"`
		Attempt    int    `json:"attempt"`
		LeaseToken string `json:"leaseToken"`
	}
	if err := json.Unmarshal(claimedResult.Body.Bytes(), &claimed); err != nil || claimed.JobID != jobID || claimed.Text != text || claimed.Attempt != 1 || claimed.LeaseToken == "" {
		t.Fatalf("claim payload = %#v, %v", claimed, err)
	}
	if claimed.Type != store.WorkerJobWordCountType || len(claimed.LeaseToken) != 43 {
		t.Fatalf("claim operation or token is invalid: %#v", claimed)
	}

	result := store.WorkerJobResult{Words: 4, Runes: len([]rune(text)), Bytes: len(text)}
	completionBody, _ := json.Marshal(map[string]any{"leaseToken": claimed.LeaseToken, "result": result})
	completeTarget := workerJobsCompleteTarget(worker.ID, jobID)
	complete := signedWorkerJobRequest(t, http.MethodPost, completeTarget, completionBody, workerKey, "worker-job-complete-e2e-00001")
	completed := httptest.NewRecorder()
	server.Handler().ServeHTTP(completed, complete)
	if completed.Code != http.StatusNoContent {
		t.Fatalf("complete status=%d body=%s", completed.Code, completed.Body.String())
	}

	getTarget := "/api/v1/workers/" + worker.ID + "/jobs/" + jobID
	get := signedAPIRequest(t, codec, ownerKey, http.MethodGet, getTarget, nil, false, "nonce-job-read-e2e-000000001")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, get)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), text) || strings.Contains(response.Body.String(), claimed.LeaseToken) ||
		!strings.Contains(response.Body.String(), `"state":"succeeded"`) || !strings.Contains(response.Body.String(), `"words":4`) {
		t.Fatalf("owner job response leaked private fields or missed result: %d %s", response.Code, response.Body.String())
	}
}

func TestWorkerPoolRoutesTextJobToOneSelectedWorkerAndHidesPoolDetailsFromWorkers(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	first, firstKey := pairLinuxWorkerAgent(t, server, repository, ownerKey, codec, "pool-route-worker-a")
	second, secondKey := pairLinuxWorkerAgent(t, server, repository, ownerKey, codec, "pool-route-worker-b")
	text := "private pool input to one selected worker"
	createBody, err := json.Marshal(map[string]any{"type": store.WorkerJobWordCountType, "text": text,
		"eligibleWorkerIds": []string{first.ID, second.ID}})
	if err != nil {
		t.Fatal(err)
	}
	created := httptest.NewRecorder()
	server.Handler().ServeHTTP(created, signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/pool/jobs", createBody, true,
		"nonce-pool-route-create-0000001"))
	if created.Code != http.StatusAccepted || strings.Contains(created.Body.String(), text) || strings.Contains(created.Body.String(), "leaseToken") {
		t.Fatalf("pool create response=%d %s", created.Code, created.Body.String())
	}
	var ownerJob struct {
		JobID             string   `json:"jobId"`
		RoutingMode       string   `json:"routingMode"`
		EligibleWorkerIDs []string `json:"eligibleWorkerIds"`
		AssignedWorkerID  string   `json:"assignedWorkerId"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &ownerJob); err != nil || ownerJob.JobID == "" || ownerJob.RoutingMode != "pool" ||
		len(ownerJob.EligibleWorkerIDs) != 2 || ownerJob.AssignedWorkerID != "" {
		t.Fatalf("created owner pool job=%#v err=%v body=%s", ownerJob, err, created.Body.String())
	}
	firstClaim := httptest.NewRecorder()
	server.Handler().ServeHTTP(firstClaim, signedWorkerJobRequest(t, http.MethodPost, workerJobsClaimTarget(first.ID), nil, firstKey,
		"pool-route-first-claim-request-01"))
	if firstClaim.Code != http.StatusOK || !strings.Contains(firstClaim.Body.String(), text) || strings.Contains(firstClaim.Body.String(), "eligibleWorkerIds") ||
		strings.Contains(firstClaim.Body.String(), second.ID) {
		t.Fatalf("single candidate claim=%d %s", firstClaim.Code, firstClaim.Body.String())
	}
	var claim struct {
		JobID      string `json:"jobId"`
		Type       string `json:"type"`
		Text       string `json:"text"`
		LeaseToken string `json:"leaseToken"`
	}
	if err := json.Unmarshal(firstClaim.Body.Bytes(), &claim); err != nil || claim.JobID != ownerJob.JobID || claim.Text != text || claim.LeaseToken == "" {
		t.Fatalf("first worker claim=%#v err=%v", claim, err)
	}
	secondClaim := httptest.NewRecorder()
	server.Handler().ServeHTTP(secondClaim, signedWorkerJobRequest(t, http.MethodPost, workerJobsClaimTarget(second.ID), nil, secondKey,
		"pool-route-second-claim-request-01"))
	if secondClaim.Code != http.StatusNoContent || strings.Contains(secondClaim.Body.String(), text) {
		t.Fatalf("nonwinning candidate received the job: %d %s", secondClaim.Code, secondClaim.Body.String())
	}
	result := store.WorkerJobResult{Words: len(strings.Fields(text)), Runes: len([]rune(text)), Bytes: len(text)}
	completionBody, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": result})
	wrongWorker := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongWorker, signedWorkerJobRequest(t, http.MethodPost, workerJobsCompleteTarget(second.ID, claim.JobID), completionBody,
		secondKey, "pool-route-wrong-worker-complete"))
	if wrongWorker.Code != http.StatusConflict {
		t.Fatalf("nonassigned worker completion=%d %s", wrongWorker.Code, wrongWorker.Body.String())
	}
	completed := httptest.NewRecorder()
	server.Handler().ServeHTTP(completed, signedWorkerJobRequest(t, http.MethodPost, workerJobsCompleteTarget(first.ID, claim.JobID), completionBody,
		firstKey, "pool-route-first-completion-0001"))
	if completed.Code != http.StatusNoContent {
		t.Fatalf("assigned worker completion=%d %s", completed.Code, completed.Body.String())
	}
	status := httptest.NewRecorder()
	server.Handler().ServeHTTP(status, signedAPIRequest(t, codec, ownerKey, http.MethodGet,
		"/api/v1/workers/pool/jobs/"+ownerJob.JobID, nil, false, "nonce-pool-route-status-00000001"))
	if status.Code != http.StatusOK || strings.Contains(status.Body.String(), text) || strings.Contains(status.Body.String(), claim.LeaseToken) ||
		!strings.Contains(status.Body.String(), `"state":"succeeded"`) || !strings.Contains(status.Body.String(), `"assignedWorkerId":"`+first.ID+`"`) ||
		!strings.Contains(status.Body.String(), first.ID) || !strings.Contains(status.Body.String(), second.ID) {
		t.Fatalf("owner pool status=%d %s", status.Code, status.Body.String())
	}
	cancelText := "cancel before claim"
	cancelCreateBody, _ := json.Marshal(map[string]any{"type": store.WorkerJobWordCountType, "text": cancelText,
		"eligibleWorkerIds": []string{first.ID, second.ID}})
	cancelCreated := httptest.NewRecorder()
	server.Handler().ServeHTTP(cancelCreated, signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/pool/jobs", cancelCreateBody, true,
		"nonce-pool-cancel-create-0000001"))
	if cancelCreated.Code != http.StatusAccepted {
		t.Fatalf("second pool create=%d %s", cancelCreated.Code, cancelCreated.Body.String())
	}
	var cancelJob struct {
		JobID string `json:"jobId"`
	}
	if err := json.Unmarshal(cancelCreated.Body.Bytes(), &cancelJob); err != nil || cancelJob.JobID == "" {
		t.Fatalf("cancel job create response=%s err=%v", cancelCreated.Body.String(), err)
	}
	cancelled := httptest.NewRecorder()
	server.Handler().ServeHTTP(cancelled, signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/workers/pool/jobs/"+cancelJob.JobID+"/cancel", nil, true, "nonce-pool-cancel-owner-000001"))
	if cancelled.Code != http.StatusOK || !strings.Contains(cancelled.Body.String(), `"state":"cancelled"`) {
		t.Fatalf("pool cancellation=%d %s", cancelled.Code, cancelled.Body.String())
	}
	for index, candidate := range []struct {
		worker store.Worker
		key    ed25519.PrivateKey
	}{{first, firstKey}, {second, secondKey}} {
		poll := httptest.NewRecorder()
		server.Handler().ServeHTTP(poll, signedWorkerJobRequest(t, http.MethodPost, workerJobsClaimTarget(candidate.worker.ID), nil,
			candidate.key, fmt.Sprintf("pool-cancelled-claim-%02d-000001", index)))
		if poll.Code != http.StatusNoContent || strings.Contains(poll.Body.String(), cancelText) {
			t.Fatalf("cancelled job was claimed: %d %s", poll.Code, poll.Body.String())
		}
	}
}

func TestWorkerPoolCreationRejectsSmallDuplicateAndIncompatibleCandidateSets(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	first, _ := pairLinuxWorkerAgent(t, server, repository, ownerKey, codec, "pool-validate-worker-a")
	second, _ := pairLinuxWorkerAgent(t, server, repository, ownerKey, codec, "pool-validate-worker-b")
	for _, test := range []struct {
		name       string
		workerIDs  []string
		jobType    string
		wantStatus int
	}{
		{name: "one worker", workerIDs: []string{first.ID}, jobType: store.WorkerJobWordCountType, wantStatus: http.StatusBadRequest},
		{name: "duplicate worker", workerIDs: []string{first.ID, first.ID}, jobType: store.WorkerJobWordCountType, wantStatus: http.StatusBadRequest},
		{name: "unknown operation", workerIDs: []string{first.ID, second.ID}, jobType: "shell.exec", wantStatus: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{"type": test.jobType, "text": "bounded input", "eligibleWorkerIds": test.workerIDs})
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/pool/jobs", body, true,
				"nonce-pool-validation-"+strings.ReplaceAll(test.name, " ", "-")+"-0001"))
			if response.Code != test.wantStatus {
				t.Fatalf("pool create status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestCSVSummaryWorkerJobEndToEndAndRejectsInvalidInput(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	worker, workerKey := pairLinuxWorkerAgent(t, server, repository, ownerKey, codec, "csv-summary-worker")
	text := "city,note\nA,hello\nB,\n"
	jobID := createWorkerJobViaAPIType(t, server, codec, ownerKey, worker.ID, store.WorkerJobCSVSummaryType, text, "nonce-csv-job-create-00000001")
	badRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/jobs",
		[]byte(`{"type":"text.csv-summary","text":"a,b\n1\n"}`), true, "nonce-csv-job-invalid-000001")
	badResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(badResponse, badRequest)
	if badResponse.Code != http.StatusBadRequest {
		t.Fatalf("ragged CSV status=%d body=%s", badResponse.Code, badResponse.Body.String())
	}
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost, workerJobsClaimTarget(worker.ID), nil, workerKey, "csv-job-claim-request-00001"))
	if claimResponse.Code != http.StatusOK {
		t.Fatalf("CSV claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}
	var claim struct {
		JobID      string `json:"jobId"`
		Type       string `json:"type"`
		Text       string `json:"text"`
		LeaseToken string `json:"leaseToken"`
	}
	if err := json.Unmarshal(claimResponse.Body.Bytes(), &claim); err != nil || claim.JobID != jobID || claim.Type != store.WorkerJobCSVSummaryType || claim.Text != text {
		t.Fatalf("CSV claim=%#v err=%v", claim, err)
	}
	result, err := workerjob.Compute(store.WorkerJobCSVSummaryType, text)
	if err != nil {
		t.Fatal(err)
	}
	completion, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": result})
	completeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(completeResponse, signedWorkerJobRequest(t, http.MethodPost, workerJobsCompleteTarget(worker.ID, jobID), completion, workerKey, "csv-job-complete-request-0001"))
	if completeResponse.Code != http.StatusNoContent {
		t.Fatalf("CSV completion status=%d body=%s", completeResponse.Code, completeResponse.Body.String())
	}
	status := httptest.NewRecorder()
	server.Handler().ServeHTTP(status, signedAPIRequest(t, codec, ownerKey, http.MethodGet,
		"/api/v1/workers/"+worker.ID+"/jobs/"+jobID, nil, false, "nonce-csv-job-read-status-0001"))
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"csvSummary":{"rows":2,"columns":[{"index":0,"nonEmpty":2},{"index":1,"nonEmpty":1}]}`) ||
		strings.Contains(status.Body.String(), "hello") || strings.Contains(status.Body.String(), "city") {
		t.Fatalf("CSV status response=%d %s", status.Code, status.Body.String())
	}
}

func TestJSONSummaryWorkerJobEndToEndAndRejectsInvalidInput(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	worker, workerKey := pairLinuxWorkerAgent(t, server, repository, ownerKey, codec, "json-summary-worker")
	text := `{"user":"private","nested":[{},null,true,3.5]}`
	jobID := createWorkerJobViaAPIType(t, server, codec, ownerKey, worker.ID, store.WorkerJobJSONSummaryType, text, "nonce-json-job-create-00000001")
	badRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/jobs",
		[]byte(`{"type":"text.json-summary","text":"{bad}"}`), true, "nonce-json-job-invalid-000001")
	badResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(badResponse, badRequest)
	if badResponse.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON status=%d body=%s", badResponse.Code, badResponse.Body.String())
	}
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost, workerJobsClaimTarget(worker.ID), nil, workerKey, "json-job-claim-request-00001"))
	if claimResponse.Code != http.StatusOK {
		t.Fatalf("JSON claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}
	var claim struct {
		JobID      string `json:"jobId"`
		Type       string `json:"type"`
		Text       string `json:"text"`
		LeaseToken string `json:"leaseToken"`
	}
	if err := json.Unmarshal(claimResponse.Body.Bytes(), &claim); err != nil || claim.JobID != jobID || claim.Type != store.WorkerJobJSONSummaryType || claim.Text != text {
		t.Fatalf("JSON claim=%#v err=%v", claim, err)
	}
	result, err := workerjob.Compute(store.WorkerJobJSONSummaryType, text)
	if err != nil {
		t.Fatal(err)
	}
	wrongResult := *result.JSONSummary
	wrongResult.Objects++
	wrong, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": store.WorkerJobResult{
		Words: result.Words, Runes: result.Runes, Bytes: result.Bytes, JSONSummary: &wrongResult}})
	wrongResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongResponse, signedWorkerJobRequest(t, http.MethodPost, workerJobsCompleteTarget(worker.ID, jobID), wrong, workerKey, "json-job-wrong-result-000001"))
	if wrongResponse.Code != http.StatusConflict {
		t.Fatalf("wrong JSON result status=%d body=%s", wrongResponse.Code, wrongResponse.Body.String())
	}
	completion, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": result})
	completeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(completeResponse, signedWorkerJobRequest(t, http.MethodPost, workerJobsCompleteTarget(worker.ID, jobID), completion, workerKey, "json-job-complete-request-0001"))
	if completeResponse.Code != http.StatusNoContent {
		t.Fatalf("JSON completion status=%d body=%s", completeResponse.Code, completeResponse.Body.String())
	}
	status := httptest.NewRecorder()
	server.Handler().ServeHTTP(status, signedAPIRequest(t, codec, ownerKey, http.MethodGet,
		"/api/v1/workers/"+worker.ID+"/jobs/"+jobID, nil, false, "nonce-json-job-read-status-0001"))
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"jsonSummary"`) || strings.Contains(status.Body.String(), "private") || strings.Contains(status.Body.String(), "nested") {
		t.Fatalf("JSON owner status leaked input or omitted summary: %d %s", status.Code, status.Body.String())
	}
}

func TestLogSummaryWorkerJobEndToEndAndRejectsWrongShapes(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	worker, workerKey := pairLinuxWorkerAgent(t, server, repository, ownerKey, codec, "log-summary-worker")
	text := "[INFO] service started\nprivate marker\n \t\n[ERROR] failed"
	jobID := createWorkerJobViaAPIType(t, server, codec, ownerKey, worker.ID, store.WorkerJobLogSummaryType, text, "nonce-log-job-create-00000001")
	tooManyLines, _ := json.Marshal(map[string]string{"type": store.WorkerJobLogSummaryType,
		"text": strings.Repeat("x\n", workerjob.MaxLogSummaryLines) + "x"})
	badRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/jobs",
		tooManyLines, true, "nonce-log-job-invalid-000001")
	badResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(badResponse, badRequest)
	if badResponse.Code != http.StatusBadRequest {
		t.Fatalf("over-limit log input status=%d body=%s", badResponse.Code, badResponse.Body.String())
	}
	claimResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimResponse, signedWorkerJobRequest(t, http.MethodPost, workerJobsClaimTarget(worker.ID), nil, workerKey, "log-job-claim-request-000001"))
	if claimResponse.Code != http.StatusOK {
		t.Fatalf("log-summary claim status=%d body=%s", claimResponse.Code, claimResponse.Body.String())
	}
	var claim struct {
		JobID      string `json:"jobId"`
		Type       string `json:"type"`
		Text       string `json:"text"`
		LeaseToken string `json:"leaseToken"`
	}
	if err := json.Unmarshal(claimResponse.Body.Bytes(), &claim); err != nil || claim.JobID != jobID ||
		claim.Type != store.WorkerJobLogSummaryType || claim.Text != text {
		t.Fatalf("log-summary claim=%#v err=%v", claim, err)
	}
	result, err := workerjob.Compute(store.WorkerJobLogSummaryType, text)
	if err != nil {
		t.Fatal(err)
	}
	wrongSummary := *result.LogSummary
	wrongSummary.Error++
	wrong, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": map[string]any{"logSummary": wrongSummary}})
	wrongResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongResponse, signedWorkerJobRequest(t, http.MethodPost, workerJobsCompleteTarget(worker.ID, jobID), wrong, workerKey, "log-job-wrong-result-000001"))
	if wrongResponse.Code != http.StatusConflict {
		t.Fatalf("wrong log-summary result status=%d body=%s", wrongResponse.Code, wrongResponse.Body.String())
	}
	extraField, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken,
		"result": map[string]any{"logSummary": result.LogSummary, "words": 0}})
	extraResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(extraResponse, signedWorkerJobRequest(t, http.MethodPost, workerJobsCompleteTarget(worker.ID, jobID), extraField, workerKey, "log-job-extra-result-000001"))
	if extraResponse.Code != http.StatusConflict {
		t.Fatalf("extra-field log-summary result status=%d body=%s", extraResponse.Code, extraResponse.Body.String())
	}
	completion, _ := json.Marshal(map[string]any{"leaseToken": claim.LeaseToken, "result": result})
	completeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(completeResponse, signedWorkerJobRequest(t, http.MethodPost, workerJobsCompleteTarget(worker.ID, jobID), completion, workerKey, "log-job-complete-request-0001"))
	if completeResponse.Code != http.StatusNoContent {
		t.Fatalf("log-summary completion status=%d body=%s", completeResponse.Code, completeResponse.Body.String())
	}
	status := httptest.NewRecorder()
	server.Handler().ServeHTTP(status, signedAPIRequest(t, codec, ownerKey, http.MethodGet,
		"/api/v1/workers/"+worker.ID+"/jobs/"+jobID, nil, false, "nonce-log-job-read-status-00001"))
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"logSummary"`) ||
		strings.Contains(status.Body.String(), "private marker") || strings.Contains(status.Body.String(), "service started") ||
		strings.Contains(status.Body.String(), `"words"`) {
		t.Fatalf("log-summary owner status leaked input or had wrong shape: %d %s", status.Code, status.Body.String())
	}
}

func pairLinuxWorkerAgent(t *testing.T, server *Server, repository *store.Store, ownerKey ed25519.PrivateKey, codec *auth.SessionCodec, workerID string) (store.Worker, ed25519.PrivateKey) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"workerId": workerID})
	issue := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/pairings", body, true, "nonce-pair-agent-issue-"+workerID)
	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, issue)
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue pairing for agent: %d %s", issued.Code, issued.Body.String())
	}
	var pairing struct {
		Code string `json:"pairingCode"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &pairing); err != nil || pairing.Code == "" {
		t.Fatalf("pairing response: %s, %v", issued.Body.String(), err)
	}
	coordinator := httptest.NewTLSServer(server.Handler())
	t.Cleanup(coordinator.Close)
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := workeragent.Pair(context.Background(), workeragent.PairOptions{Coordinator: coordinator.URL, WorkerID: workerID,
		Label: "Linux test agent", StateDir: stateDir, PairingCode: pairing.Code, HTTPClient: coordinator.Client()}); err != nil {
		t.Fatalf("pair real worker agent: %v", err)
	}
	keyBytes, err := os.ReadFile(stateDir + "/worker.key")
	if err != nil || len(keyBytes) != ed25519.PrivateKeySize {
		t.Fatalf("worker private key file size=%d err=%v", len(keyBytes), err)
	}
	worker, err := repository.GetWorkerForAuthentication(context.Background(), workerID)
	if err != nil {
		t.Fatal(err)
	}
	return worker, ed25519.PrivateKey(keyBytes)
}

func TestWorkerJobClaimReplayAndWrongResultAreRejected(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	worker, workerKey := enrollHeartbeatWorker(t, repository, "user-1", "word-count-replay")
	jobID := createWorkerJobViaAPI(t, server, codec, ownerKey, worker.ID, "one two", "nonce-job-create-replay-00001")
	requestID := "worker-job-claim-replay-0000001"
	first := httptest.NewRecorder()
	server.Handler().ServeHTTP(first, signedWorkerJobRequest(t, http.MethodPost, workerJobsClaimTarget(worker.ID), nil, workerKey, requestID))
	if first.Code != http.StatusOK {
		t.Fatalf("first claim = %d %s", first.Code, first.Body.String())
	}
	replay := httptest.NewRecorder()
	server.Handler().ServeHTTP(replay, signedWorkerJobRequest(t, http.MethodPost, workerJobsClaimTarget(worker.ID), nil, workerKey, requestID))
	if replay.Code != http.StatusUnauthorized || replay.Body.String() != firstAuthFailureBody() {
		t.Fatalf("claim replay = %d %s", replay.Code, replay.Body.String())
	}
	var claimed struct {
		LeaseToken string `json:"leaseToken"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &claimed); err != nil {
		t.Fatal(err)
	}
	wrongResult, _ := json.Marshal(map[string]any{"leaseToken": claimed.LeaseToken, "result": store.WorkerJobResult{Words: 1, Runes: 7, Bytes: 7}})
	wrong := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrong, signedWorkerJobRequest(t, http.MethodPost, workerJobsCompleteTarget(worker.ID, jobID), wrongResult, workerKey, "worker-job-wrong-result-000001"))
	if wrong.Code != http.StatusConflict {
		t.Fatalf("wrong result status=%d body=%s", wrong.Code, wrong.Body.String())
	}
	get := httptest.NewRecorder()
	server.Handler().ServeHTTP(get, signedAPIRequest(t, codec, ownerKey, http.MethodGet,
		"/api/v1/workers/"+worker.ID+"/jobs/"+jobID, nil, false, "nonce-job-read-unchanged-00001"))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"state":"leased"`) {
		t.Fatalf("wrong result changed job: %d %s", get.Code, get.Body.String())
	}
}

func TestWorkerJobEscapedTextLimit(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	worker, _ := enrollHeartbeatWorker(t, repository, "user-1", "word-count-limits")
	controlText := strings.Repeat("\x00", store.MaxWorkerJobInputBytes)
	if _, err := createWorkerJobViaAPIResult(t, server, codec, ownerKey, worker.ID, controlText, "nonce-job-null-boundary-00001"); err != nil {
		t.Fatalf("32 KiB escaped UTF-8 text was rejected: %v", err)
	}
	tooLong := strings.Repeat("x", store.MaxWorkerJobInputBytes+1)
	if _, err := createWorkerJobViaAPIResult(t, server, codec, ownerKey, worker.ID, tooLong, "nonce-job-too-long-000000001"); err == nil {
		t.Fatal("over-limit decoded text was accepted")
	}
}

func TestWorkerJobRejectsInvalidRawUTF8BeforeJSONDecoding(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	worker, _ := enrollHeartbeatWorker(t, repository, "user-1", "word-count-invalid-utf8")
	body := []byte("{\"type\":\"text.word-count\",\"text\":\"a\xffb\"}")
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+worker.ID+"/jobs", body, true,
		"nonce-worker-job-raw-utf8-invalid-001")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusBadRequest {
		t.Fatalf("invalid raw UTF-8 status=%d body=%s", result.Code, result.Body.String())
	}
}

func TestWorkerJobOwnerAndViewerAuthorization(t *testing.T) {
	server, repository, viewerKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	body, _ := json.Marshal(map[string]string{"type": store.WorkerJobWordCountType, "text": "blocked"})
	viewerRequest := signedAPIRequest(t, codec, viewerKey, http.MethodPost, "/api/v1/workers/nonexistent/jobs", body, true, "nonce-job-viewer-denied-00001")
	viewerResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(viewerResult, viewerRequest)
	if viewerResult.Code != http.StatusForbidden {
		t.Fatalf("owner route rejected viewer incorrectly: %d %s", viewerResult.Code, viewerResult.Body.String())
	}
}

func createWorkerJobViaAPI(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey, workerID, text, requestID string) string {
	t.Helper()
	jobID, err := createWorkerJobViaAPIResult(t, server, codec, ownerKey, workerID, text, requestID)
	if err != nil {
		t.Fatal(err)
	}
	return jobID
}

func createWorkerJobViaAPIResult(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey, workerID, text, requestID string) (string, error) {
	return createWorkerJobViaAPITypeResult(t, server, codec, ownerKey, workerID, store.WorkerJobWordCountType, text, requestID)
}

func createWorkerJobViaAPIType(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey, workerID, jobType, text, requestID string) string {
	t.Helper()
	jobID, err := createWorkerJobViaAPITypeResult(t, server, codec, ownerKey, workerID, jobType, text, requestID)
	if err != nil {
		t.Fatal(err)
	}
	return jobID
}

func createWorkerJobViaAPITypeResult(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey, workerID, jobType, text, requestID string) (string, error) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"type": jobType, "text": text})
	if err != nil {
		t.Fatal(err)
	}
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/workers/"+workerID+"/jobs", body, true, requestID)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		return "", fmt.Errorf("create status=%d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		JobID string `json:"jobId"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.JobID == "" {
		return "", fmt.Errorf("invalid create response %s: %v", response.Body.String(), err)
	}
	if strings.Contains(response.Body.String(), text) {
		return "", fmt.Errorf("create response returned the input text")
	}
	return result.JobID, nil
}

func signedWorkerJobRequest(t *testing.T, method, target string, body []byte, key ed25519.PrivateKey, requestID string) *http.Request {
	t.Helper()
	timestamp := time.Now().UTC().Truncate(time.Second)
	payload, err := auth.DeviceProofPayload(method, target, requestID, timestamp, body)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, target, strings.NewReader(string(body)))
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", timestamp.Format(time.RFC3339))
	request.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload)))
	return request
}

func workerJobsClaimTarget(workerID string) string {
	return "/api/v1/worker/" + workerID + "/jobs/claim"
}

func workerJobsCompleteTarget(workerID, jobID string) string {
	return "/api/v1/worker/" + workerID + "/jobs/" + jobID + "/complete"
}
