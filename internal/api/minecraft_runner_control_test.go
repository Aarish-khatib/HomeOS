package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	minecraftremote "homeos/internal/minecraft/remote"
)

type testMinecraftRunner struct {
	id         string
	privateKey ed25519.PrivateKey
}

func TestMinecraftRunnerControlEndToEndAndPauseSemantics(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	const runnerID = "control-node-01"
	runner := enrollMinecraftRunnerForControlTest(t, server, ownerKey, codec, runnerID)

	heartbeatBody := []byte(`{"runnerVersion":"1.2.3","platform":"linux-amd64","hearthsideVersion":"2.4.0","capabilities":["preflight","status"],"profileId":"world-main","runtimeState":"running","healthState":"ready","workloadEpoch":1,"observedAt":"` + time.Now().UTC().Truncate(time.Second).Format(time.RFC3339) + `"}`)
	heartbeatRequest := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/heartbeat", heartbeatBody, "00112233445566778899aabbccddeeff")
	heartbeat := httptest.NewRecorder()
	server.Handler().ServeHTTP(heartbeat, heartbeatRequest)
	if heartbeat.Code != http.StatusOK || heartbeat.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(heartbeat.Body.String(), `"runnerState":"active"`) || !strings.Contains(heartbeat.Body.String(), `"nextPollSeconds":30`) {
		t.Fatalf("runner heartbeat = %d %s headers=%#v", heartbeat.Code, heartbeat.Body.String(), heartbeat.Header())
	}
	querySignedHeartbeat := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/heartbeat?", heartbeatBody, "02112222333344445555666677778888")
	querySignedResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(querySignedResponse, querySignedHeartbeat)
	if querySignedResponse.Code != http.StatusForbidden {
		t.Fatalf("signed query-presence heartbeat was accepted: %d %s", querySignedResponse.Code, querySignedResponse.Body.String())
	}
	tamperedPathHeartbeat := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/heartbeat", heartbeatBody, "03112222333344445555666677778888")
	tamperedPathHeartbeat.URL.RawPath = "/api/v1/minecraft/runner/%63" + runnerID[1:] + "/heartbeat"
	tamperedPathResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(tamperedPathResponse, tamperedPathHeartbeat)
	if tamperedPathResponse.Code != http.StatusForbidden {
		t.Fatalf("escaped-path-modified heartbeat was accepted: %d %s", tamperedPathResponse.Code, tamperedPathResponse.Body.String())
	}
	replayedHeartbeatRequest := httptest.NewRequest(http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/heartbeat", bytes.NewReader(heartbeatBody))
	for _, name := range []string{"X-HomeOS-Request-ID", "X-HomeOS-Timestamp", "X-HomeOS-Runner-Signature"} {
		replayedHeartbeatRequest.Header.Set(name, heartbeatRequest.Header.Get(name))
	}
	replayedHeartbeat := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayedHeartbeat, replayedHeartbeatRequest)
	if replayedHeartbeat.Code != http.StatusConflict {
		t.Fatalf("replayed heartbeat = %d %s", replayedHeartbeat.Code, replayedHeartbeat.Body.String())
	}

	ownerStatusRequest := signedAPIRequest(t, codec, ownerKey, http.MethodGet,
		"/api/v1/minecraft/runners/"+runnerID+"/status", nil, false, "nonce-mc-runner-status-owner-01")
	ownerStatus := httptest.NewRecorder()
	server.Handler().ServeHTTP(ownerStatus, ownerStatusRequest)
	if ownerStatus.Code != http.StatusOK || ownerStatus.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(ownerStatus.Body.String(), `"heartbeatFreshness":"fresh"`) ||
		!strings.Contains(ownerStatus.Body.String(), `"lastReportedRuntimeState":"running"`) {
		t.Fatalf("owner runner status = %d %s", ownerStatus.Code, ownerStatus.Body.String())
	}

	statusJob := enqueueControlJobForTest(t, server, codec, ownerKey, runnerID, "status", "world-main", "nonce-mc-runner-job-status-0001", "homeos-status-idempotency-key-001")
	replayRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/minecraft/runners/"+runnerID+"/jobs", []byte(`{"profileId":"world-main","kind":"status"}`), true,
		"nonce-mc-runner-job-status-0002", "homeos-status-idempotency-key-001")
	replayResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayResponse, replayRequest)
	if replayResponse.Code != http.StatusOK || !strings.Contains(replayResponse.Body.String(), `"jobId":"`+statusJob+`"`) {
		t.Fatalf("idempotent runner job replay = %d %s", replayResponse.Code, replayResponse.Body.String())
	}
	conflictingReplay := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/minecraft/runners/"+runnerID+"/jobs", []byte(`{"profileId":"world-main","kind":"preflight"}`), true,
		"nonce-mc-runner-job-status-0003", "homeos-status-idempotency-key-001")
	conflictResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(conflictResponse, conflictingReplay)
	if conflictResponse.Code != http.StatusConflict {
		t.Fatalf("conflicting idempotency replay = %d %s", conflictResponse.Code, conflictResponse.Body.String())
	}
	preflightJob := enqueueControlJobForTest(t, server, codec, ownerKey, runnerID, "preflight", "world-main", "nonce-mc-runner-job-pref-00001", "homeos-pref-idempotency-key-000001")

	claimBody := []byte(`{"protocolVersion":1}`)
	claimRequest := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/jobs/claim", claimBody, "11112222333344445555666677778888")
	claimed := httptest.NewRecorder()
	server.Handler().ServeHTTP(claimed, claimRequest)
	if claimed.Code != http.StatusOK || claimed.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(claimed.Body.String(), `"jobId":"`+statusJob+`"`) || !strings.Contains(claimed.Body.String(), `"leaseExpiresAt"`) {
		t.Fatalf("runner claim = %d %s", claimed.Code, claimed.Body.String())
	}
	var lease struct {
		JobID   string `json:"jobId"`
		LeaseID string `json:"leaseId"`
	}
	if err := json.Unmarshal(claimed.Body.Bytes(), &lease); err != nil || lease.JobID != statusJob || len(lease.LeaseID) != 32 {
		t.Fatalf("claimed lease = %#v err=%v", lease, err)
	}
	replayedClaimRequest := httptest.NewRequest(http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/jobs/claim", bytes.NewReader(claimBody))
	for _, name := range []string{"X-HomeOS-Request-ID", "X-HomeOS-Timestamp", "X-HomeOS-Runner-Signature"} {
		replayedClaimRequest.Header.Set(name, claimRequest.Header.Get(name))
	}
	replayedClaim := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayedClaim, replayedClaimRequest)
	if replayedClaim.Code != http.StatusConflict {
		t.Fatalf("replayed claim request = %d %s", replayedClaim.Code, replayedClaim.Body.String())
	}
	retriedClaimRequest := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/jobs/claim", claimBody, "12112222333344445555666677778888")
	retriedClaim := httptest.NewRecorder()
	server.Handler().ServeHTTP(retriedClaim, retriedClaimRequest)
	var retriedLease struct {
		LeaseID string `json:"leaseId"`
	}
	if retriedClaim.Code != http.StatusOK || json.Unmarshal(retriedClaim.Body.Bytes(), &retriedLease) != nil || retriedLease.LeaseID != lease.LeaseID {
		t.Fatalf("active lease retry did not return the same lease: %d %s", retriedClaim.Code, retriedClaim.Body.String())
	}

	pause := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/minecraft/runners/"+runnerID+"/pause", nil, true, "nonce-mc-runner-pause-control-01")
	paused := httptest.NewRecorder()
	server.Handler().ServeHTTP(paused, pause)
	if paused.Code != http.StatusOK || !strings.Contains(paused.Body.String(), `"state":"paused"`) {
		t.Fatalf("pause runner = %d %s", paused.Code, paused.Body.String())
	}
	pausedHeartbeatRequest := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/heartbeat", heartbeatBody, "21112222333344445555666677778888")
	pausedHeartbeat := httptest.NewRecorder()
	server.Handler().ServeHTTP(pausedHeartbeat, pausedHeartbeatRequest)
	if pausedHeartbeat.Code != http.StatusOK || !strings.Contains(pausedHeartbeat.Body.String(), `"runnerState":"paused"`) {
		t.Fatalf("paused runner heartbeat = %d %s", pausedHeartbeat.Code, pausedHeartbeat.Body.String())
	}
	pausedClaimRequest := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/jobs/claim", claimBody, "31112222333344445555666677778888")
	pausedClaim := httptest.NewRecorder()
	server.Handler().ServeHTTP(pausedClaim, pausedClaimRequest)
	if pausedClaim.Code != http.StatusNoContent || pausedClaim.Header().Get("Retry-After") == "" {
		t.Fatalf("paused runner claimed new work: %d %s headers=%#v", pausedClaim.Code, pausedClaim.Body.String(), pausedClaim.Header())
	}

	progressBody := []byte(`{"leaseId":"` + lease.LeaseID + `","phase":"checking","progress":0}`)
	progress := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/jobs/"+statusJob+"/progress", progressBody, "41112222333344445555666677778888")
	progressResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(progressResponse, progress)
	if progressResponse.Code != http.StatusOK || !strings.Contains(progressResponse.Body.String(), `"state":"running"`) {
		t.Fatalf("paused runner progress = %d %s", progressResponse.Code, progressResponse.Body.String())
	}
	progressBody = []byte(`{"leaseId":"` + lease.LeaseID + `","phase":"checking","progress":50}`)
	progress = signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/jobs/"+statusJob+"/progress", progressBody, "51112222333344445555666677778888")
	progressResponse = httptest.NewRecorder()
	server.Handler().ServeHTTP(progressResponse, progress)
	if progressResponse.Code != http.StatusOK || !strings.Contains(progressResponse.Body.String(), `"progress":50`) {
		t.Fatalf("monotonic runner progress = %d %s", progressResponse.Code, progressResponse.Body.String())
	}

	resultBody := []byte(`{"leaseId":"` + lease.LeaseID + `","state":"succeeded","code":"ok","runtimeState":"running","healthState":"ready","workloadEpoch":1,"profileId":"world-main","observedAt":"` + time.Now().UTC().Truncate(time.Second).Format(time.RFC3339) + `"}`)
	result := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/jobs/"+statusJob+"/result", resultBody, "61112222333344445555666677778888")
	resultResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(resultResponse, result)
	if resultResponse.Code != http.StatusOK || !strings.Contains(resultResponse.Body.String(), `"state":"succeeded"`) {
		t.Fatalf("runner result = %d %s", resultResponse.Code, resultResponse.Body.String())
	}

	ownerJobRequest := signedAPIRequest(t, codec, ownerKey, http.MethodGet,
		"/api/v1/minecraft/runners/"+runnerID+"/profiles/world-main/jobs/"+statusJob, nil, false,
		"nonce-mc-runner-job-read-owner-01")
	ownerJob := httptest.NewRecorder()
	server.Handler().ServeHTTP(ownerJob, ownerJobRequest)
	if ownerJob.Code != http.StatusOK || ownerJob.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(ownerJob.Body.String(), `"state":"succeeded"`) {
		t.Fatalf("owner job status = %d %s", ownerJob.Code, ownerJob.Body.String())
	}

	resume := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/minecraft/runners/"+runnerID+"/resume", nil, true, "nonce-mc-runner-resume-control-01")
	resumed := httptest.NewRecorder()
	server.Handler().ServeHTTP(resumed, resume)
	if resumed.Code != http.StatusOK {
		t.Fatalf("resume runner = %d %s", resumed.Code, resumed.Body.String())
	}
	secondClaimRequest := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/jobs/claim", claimBody, "71112222333344445555666677778888")
	secondClaim := httptest.NewRecorder()
	server.Handler().ServeHTTP(secondClaim, secondClaimRequest)
	if secondClaim.Code != http.StatusOK || !strings.Contains(secondClaim.Body.String(), `"jobId":"`+preflightJob+`"`) {
		t.Fatalf("second runner claim = %d %s", secondClaim.Code, secondClaim.Body.String())
	}
	revoke := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/minecraft/runners/"+runnerID+"/revoke", nil, true, "nonce-mc-runner-revoke-control-01")
	revoked := httptest.NewRecorder()
	server.Handler().ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"state":"revoked"`) {
		t.Fatalf("revoke runner = %d %s", revoked.Code, revoked.Body.String())
	}
	revokedHeartbeatRequest := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/heartbeat", heartbeatBody, "82112222333344445555666677778888")
	revokedHeartbeat := httptest.NewRecorder()
	server.Handler().ServeHTTP(revokedHeartbeat, revokedHeartbeatRequest)
	if revokedHeartbeat.Code != http.StatusForbidden {
		t.Fatalf("revoked runner heartbeat = %d %s", revokedHeartbeat.Code, revokedHeartbeat.Body.String())
	}
}

func TestMinecraftRunnerControlRequiresOwnerAndCSRFForEnqueue(t *testing.T) {
	admin, adminRepository, adminKey, adminCodec := newTestServer(t, "admin")
	defer adminRepository.Close()
	status := signedAPIRequest(t, adminCodec, adminKey, http.MethodGet,
		"/api/v1/minecraft/runners/not-a-real-runner/status", nil, false, "nonce-mc-runner-status-admin-1")
	denied := httptest.NewRecorder()
	admin.Handler().ServeHTTP(denied, status)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("non-owner runner status = %d %s", denied.Code, denied.Body.String())
	}

	owner, ownerRepository, ownerKey, ownerCodec := newTestServer(t, "owner")
	defer ownerRepository.Close()
	runner := enrollMinecraftRunnerForControlTest(t, owner, ownerKey, ownerCodec, "csrf-control-node")
	_ = runner
	body := []byte(`{"profileId":"world-main","kind":"status"}`)
	noCSRF := signedAPIRequest(t, ownerCodec, ownerKey, http.MethodPost,
		"/api/v1/minecraft/runners/csrf-control-node/jobs", body, false, "nonce-mc-runner-job-no-csrf-1", "homeos-csrf-idempotency-key-0001")
	response := httptest.NewRecorder()
	owner.Handler().ServeHTTP(response, noCSRF)
	if response.Code != http.StatusForbidden {
		t.Fatalf("runner job enqueue without CSRF = %d %s", response.Code, response.Body.String())
	}
}

func enrollMinecraftRunnerForControlTest(t *testing.T, server *Server, ownerKey ed25519.PrivateKey, codec *auth.SessionCodec, runnerID string) testMinecraftRunner {
	t.Helper()
	issueBody, err := json.Marshal(map[string]string{"runnerId": runnerID})
	if err != nil {
		t.Fatal(err)
	}
	issue := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/minecraft/runners/pairings", issueBody,
		true, "nonce-mc-control-pair-"+runnerID)
	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, issue)
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue test pairing = %d %s", issued.Code, issued.Body.String())
	}
	var pairing struct {
		PairingCode string `json:"pairingCode"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &pairing); err != nil || pairing.PairingCode == "" {
		t.Fatalf("decode test pairing: %v", err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	binding, err := minecraftremote.NewAgeRecipientBinding(runnerID, agePair.KeyID(), agePair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	bindingSignature, err := minecraftremote.SignAgeRecipientBinding(binding, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	candidate := minecraftRunnerCandidateRequest{RunnerID: runnerID, PairingCode: pairing.PairingCode,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), AgeBinding: binding, AgeBindingSignature: bindingSignature}
	candidateBody, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	challengeRequest := signedMinecraftRunnerRequest(t, privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/pairing/challenge", candidateBody,
		"81112222333344445555666677778888")
	challengeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(challengeResponse, challengeRequest)
	if challengeResponse.Code != http.StatusOK {
		t.Fatalf("test runner challenge = %d %s", challengeResponse.Code, challengeResponse.Body.String())
	}
	var challenge minecraftremote.AgeRecipientChallenge
	if err := json.Unmarshal(challengeResponse.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	proof, err := minecraftremote.RespondToAgeRecipientChallenge(challenge, binding, agePair.SecretIdentity(), privateKey, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	redemption := minecraftRunnerRedeemRequest{RunnerID: runnerID, PairingCode: pairing.PairingCode,
		PublicKey: candidate.PublicKey, AgeBinding: binding, AgeBindingSignature: bindingSignature, Proof: proof}
	redeemBody, err := json.Marshal(redemption)
	if err != nil {
		t.Fatal(err)
	}
	redeemRequest := signedMinecraftRunnerRequest(t, privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/pairing/redeem", redeemBody,
		"91112222333344445555666677778888")
	redeemed := httptest.NewRecorder()
	server.Handler().ServeHTTP(redeemed, redeemRequest)
	if redeemed.Code != http.StatusCreated {
		t.Fatalf("test runner redemption = %d %s", redeemed.Code, redeemed.Body.String())
	}
	return testMinecraftRunner{id: runnerID, privateKey: privateKey}
}

func enqueueControlJobForTest(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey,
	runnerID, kind, profileID, requestID, idempotencyKey string) string {
	t.Helper()
	body := []byte(fmt.Sprintf(`{"profileId":%q,"kind":%q}`, profileID, kind))
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/minecraft/runners/"+runnerID+"/jobs", body, true, requestID, idempotencyKey)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("enqueue %s runner job = %d %s", kind, response.Code, response.Body.String())
	}
	var job struct {
		JobID string `json:"jobId"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &job); err != nil || len(job.JobID) != 32 {
		t.Fatalf("decode enqueued runner job: %#v err=%v", job, err)
	}
	return job.JobID
}

func TestMinecraftRunnerHeartbeatValidationMatchesStoreEnums(t *testing.T) {
	valid := minecraftRunnerHeartbeatInput{RunnerVersion: "1.0", Platform: "linux-amd64", HearthsideVersion: "1.0",
		Capabilities: []string{"preflight", "status"}, ProfileID: "", RuntimeState: "unknown", HealthState: "unknown",
		ObservedAt: time.Now().UTC()}
	if !validMinecraftRunnerHeartbeatInput(valid) {
		t.Fatal("valid bounded Linux heartbeat was rejected")
	}
	valid.Platform = "windows-amd64"
	if validMinecraftRunnerHeartbeatInput(valid) {
		t.Fatal("unsupported runner platform was accepted")
	}
	valid.Platform = "linux-amd64"
	valid.Capabilities = []string{"status", "preflight"}
	if validMinecraftRunnerHeartbeatInput(valid) {
		t.Fatal("unsorted runner capabilities were accepted")
	}
}

func TestMinecraftRunnerHeartbeatFreshnessUsesServerReceiptTime(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	if freshness, age, valid := minecraftRunnerHeartbeatFreshness(nil, now); !valid || freshness != "never" || age != nil {
		t.Fatalf("never heartbeat freshness = %q %v %v", freshness, age, valid)
	}
	freshAt := now.Add(-minecraftRunnerHeartbeatFreshnessWindow + time.Second)
	if freshness, age, valid := minecraftRunnerHeartbeatFreshness(&freshAt, now); !valid || freshness != "fresh" || age == nil || *age != int64(minecraftRunnerHeartbeatFreshnessWindow/time.Second)-1 {
		t.Fatalf("fresh heartbeat freshness = %q %v %v", freshness, age, valid)
	}
	staleAt := now.Add(-minecraftRunnerHeartbeatFreshnessWindow)
	if freshness, age, valid := minecraftRunnerHeartbeatFreshness(&staleAt, now); !valid || freshness != "stale" || age == nil || *age != int64(minecraftRunnerHeartbeatFreshnessWindow/time.Second) {
		t.Fatalf("stale heartbeat freshness = %q %v %v", freshness, age, valid)
	}
	futureAt := now.Add(time.Second)
	if _, _, valid := minecraftRunnerHeartbeatFreshness(&futureAt, now); valid {
		t.Fatal("future server receipt time was accepted")
	}
}

func TestMinecraftRunnerControlRejectsDuplicateAndUnknownJSON(t *testing.T) {
	for _, body := range []string{
		`{"protocolVersion":1,"protocolVersion":1}`,
		`{"protocolVersion":1,"unexpected":true}`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/minecraft/runner/node/jobs/claim", strings.NewReader(body))
		var input minecraftRunnerClaimInput
		if _, err := readMinecraftRunnerJSON(httptest.NewRecorder(), request, &input); err == nil {
			t.Fatalf("strict runner job JSON accepted %s", body)
		}
	}
}

func TestMinecraftRunnerControlJobIDsAreCanonical(t *testing.T) {
	if !minecraftRemoteJobIDAPIValid("0123456789abcdef0123456789abcdef") || minecraftRemoteJobIDAPIValid(strings.ToUpper("0123456789abcdef0123456789abcdef")) ||
		minecraftRemoteJobIDAPIValid("0123456789abcdef0123456789abcdeg") {
		t.Fatal("runner remote-job ID validation is not canonical lowercase 32-hex")
	}
}
