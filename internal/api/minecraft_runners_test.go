package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

type countingRequestBody struct {
	reader io.Reader
	reads  int
}

func (b *countingRequestBody) Read(value []byte) (int, error) {
	b.reads++
	return b.reader.Read(value)
}

func (*countingRequestBody) Close() error { return nil }

func TestMinecraftRunnerPairingRateLimitPrecedesBodyReadAndIgnoresForwardedHeaders(t *testing.T) {
	now := time.Now().UTC()
	server := &Server{minecraftRunnerPairingLimiter: newMinecraftRunnerPairingRateLimiter(func() time.Time { return now })}
	for index := 0; index < minecraftRunnerPairingRateLimit-1; index++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/minecraft/runner/test/pairing/challenge", strings.NewReader(`{}`))
		request.RemoteAddr = "203.0.113.42:41000"
		request.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", index+1))
		response := httptest.NewRecorder()
		server.issueMinecraftRunnerPairingChallenge(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("allowed invalid challenge request %d = %d %s", index+1, response.Code, response.Body.String())
		}
	}
	lastAllowed := httptest.NewRequest(http.MethodPost, "/api/v1/minecraft/runner/test/pairing/redeem", strings.NewReader(`{}`))
	lastAllowed.RemoteAddr = "203.0.113.42:51000"
	lastAllowed.Header.Set("X-Forwarded-For", "192.0.2.99")
	lastResponse := httptest.NewRecorder()
	server.redeemMinecraftRunnerPairing(lastResponse, lastAllowed)
	if lastResponse.Code != http.StatusBadRequest {
		t.Fatalf("last allowed redeem request = %d %s", lastResponse.Code, lastResponse.Body.String())
	}
	body := &countingRequestBody{reader: strings.NewReader(`{"expensive":"payload"}`)}
	limited := httptest.NewRequest(http.MethodPost, "/api/v1/minecraft/runner/test/pairing/challenge", nil)
	limited.Body = body
	limited.RemoteAddr = "203.0.113.42:61000"
	limited.Header.Set("X-Forwarded-For", "192.0.2.100")
	response := httptest.NewRecorder()
	server.issueMinecraftRunnerPairingChallenge(response, limited)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || body.reads != 0 ||
		!strings.Contains(response.Body.String(), "runner_pairing_rate_limited") {
		t.Fatalf("rate-limited challenge did not stop before parsing: status=%d retry=%q reads=%d body=%s",
			response.Code, response.Header().Get("Retry-After"), body.reads, response.Body.String())
	}
}

func TestMinecraftRunnerPairingRateLimiterPrunesExpiredEntriesAndBoundsMap(t *testing.T) {
	now := time.Now().UTC()
	limiter := newMinecraftRunnerPairingRateLimiter(func() time.Time { return now })
	old := now.Add(-3 * minecraftRunnerPairingRateWindow)
	for index := 0; index < minecraftRunnerPairingRateEntries; index++ {
		limiter.entries[fmt.Sprintf("test-%d", index)] = minecraftRunnerPairingRateEntry{
			windowStarted: old, lastAllowed: old, requests: minecraftRunnerPairingRateLimit,
		}
	}
	if len(limiter.entries) != minecraftRunnerPairingRateEntries {
		t.Fatalf("test did not fill bounded map: %d", len(limiter.entries))
	}
	allowed, _ := limiter.allow("203.0.113.22:12345")
	if !allowed || len(limiter.entries) != 1 {
		t.Fatalf("expired rate entries were not pruned: allowed=%v entries=%d", allowed, len(limiter.entries))
	}
	for index := 0; index < minecraftRunnerPairingRateEntries-1; index++ {
		limiter.entries[fmt.Sprintf("test-active-%d", index)] = minecraftRunnerPairingRateEntry{windowStarted: now, lastAllowed: now, requests: 1}
	}
	if len(limiter.entries) != minecraftRunnerPairingRateEntries {
		t.Fatalf("rate map did not remain bounded: %d", len(limiter.entries))
	}
	allowed, retry := limiter.allow("192.0.2.254:12345")
	if allowed || retry != minecraftRunnerPairingRateWindow {
		t.Fatalf("new address bypassed full bounded map: allowed=%v retry=%s", allowed, retry)
	}
}

func TestMinecraftRunnerPairingChallengeAndRedemption(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	runnerID := "oracle-node-01"

	issueBody, _ := json.Marshal(map[string]string{"runnerId": runnerID})
	issue := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/minecraft/runners/pairings", issueBody,
		true, "nonce-mc-runner-pair-issue-000001")
	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, issue)
	if issued.Code != http.StatusCreated || issued.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("issue runner pairing = %d %s headers=%#v", issued.Code, issued.Body.String(), issued.Header())
	}
	var pairing struct {
		RunnerID string    `json:"runnerId"`
		Code     string    `json:"pairingCode"`
		Expires  time.Time `json:"expiresAt"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &pairing); err != nil || pairing.RunnerID != runnerID || len(pairing.Code) != 43 ||
		!pairing.Expires.After(time.Now().Add(9*time.Minute)) || !pairing.Expires.Before(time.Now().Add(11*time.Minute)) {
		t.Fatalf("runner pairing response = %#v err=%v", pairing, err)
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	transferPublicKey, transferPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(transferPrivateKey)
	server.minecraftTransferSigningPublicKey = transferPublicKey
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
	homeOSAgePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer homeOSAgePair.Clear()
	homeOSBinding, err := minecraftremote.NewAgeRecipientBinding("homeos", homeOSAgePair.KeyID(), homeOSAgePair.Recipient(), transferPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	homeOSBindingSignature, err := minecraftremote.SignAgeRecipientBinding(homeOSBinding, transferPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	server.minecraftTransferAgeBinding = &homeOSBinding
	server.minecraftTransferAgeBindingSignature = homeOSBindingSignature
	candidate := minecraftRunnerCandidateRequest{RunnerID: runnerID, PairingCode: pairing.Code,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), AgeBinding: binding, AgeBindingSignature: bindingSignature}
	challengeBody, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	challengeRequest := signedMinecraftRunnerRequest(t, privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/pairing/challenge", challengeBody, "00112233445566778899aabbccddeeff")
	challengeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(challengeResponse, challengeRequest)
	if challengeResponse.Code != http.StatusOK || challengeResponse.Header().Get("Cache-Control") != "private, no-store" ||
		strings.Contains(challengeResponse.Body.String(), agePair.SecretIdentity()) || strings.Contains(challengeResponse.Body.String(), pairing.Code) {
		t.Fatalf("runner challenge = %d %s", challengeResponse.Code, challengeResponse.Body.String())
	}
	var challenge minecraftremote.AgeRecipientChallenge
	if err := json.Unmarshal(challengeResponse.Body.Bytes(), &challenge); err != nil || challenge.EntityID != runnerID ||
		challenge.RecipientKeyID != agePair.KeyID() || challenge.ExpiresAtUnix-challenge.CreatedAtUnix != 300 || challenge.Ciphertext == "" ||
		challenge.TransferSigningKeyID != minecraftremote.Ed25519KeyID(transferPublicKey) ||
		challenge.TransferSigningPublicKey != base64.RawURLEncoding.EncodeToString(transferPublicKey) ||
		challenge.HomeOSTransferRecipientBinding == nil || *challenge.HomeOSTransferRecipientBinding != homeOSBinding || challenge.HomeOSTransferRecipientBindingSignature != homeOSBindingSignature ||
		minecraftremote.VerifyAgeRecipientBinding(*challenge.HomeOSTransferRecipientBinding, challenge.HomeOSTransferRecipientBindingSignature, transferPublicKey) != nil ||
		strings.Contains(challengeResponse.Body.String(), homeOSAgePair.SecretIdentity()) {
		t.Fatalf("invalid runner possession challenge %#v err=%v", challenge, err)
	}
	replayChallengeRequest := httptest.NewRequest(http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/pairing/challenge", bytes.NewReader(challengeBody))
	for _, header := range []string{"X-HomeOS-Request-ID", "X-HomeOS-Timestamp", "X-HomeOS-Runner-Signature"} {
		replayChallengeRequest.Header.Set(header, challengeRequest.Header.Get(header))
	}
	replayedChallenge := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayedChallenge, replayChallengeRequest)
	if replayedChallenge.Code != http.StatusForbidden || strings.Contains(replayedChallenge.Body.String(), challenge.Ciphertext) {
		t.Fatalf("replayed challenge request = %d %s", replayedChallenge.Code, replayedChallenge.Body.String())
	}
	proof, err := minecraftremote.RespondToAgeRecipientChallenge(challenge, binding, agePair.SecretIdentity(), privateKey, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	redemption := minecraftRunnerRedeemRequest{RunnerID: runnerID, PairingCode: pairing.Code,
		PublicKey: candidate.PublicKey, AgeBinding: binding, AgeBindingSignature: bindingSignature, Proof: proof}
	redeemBody, err := json.Marshal(redemption)
	if err != nil {
		t.Fatal(err)
	}
	redeemRequest := signedMinecraftRunnerRequest(t, privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/pairing/redeem", redeemBody, "ffeeddccbbaa99887766554433221100")
	redeemed := httptest.NewRecorder()
	server.Handler().ServeHTTP(redeemed, redeemRequest)
	if redeemed.Code != http.StatusCreated || redeemed.Header().Get("Cache-Control") != "private, no-store" ||
		strings.Contains(redeemed.Body.String(), pairing.Code) || strings.Contains(redeemed.Body.String(), candidate.PublicKey) ||
		strings.Contains(redeemed.Body.String(), bindingSignature) || !strings.Contains(redeemed.Body.String(), `"state":"active"`) {
		t.Fatalf("redeem runner pairing = %d %s", redeemed.Code, redeemed.Body.String())
	}

	ownerList := signedAPIRequest(t, codec, ownerKey, http.MethodGet, "/api/v1/minecraft/runners", nil, false,
		"nonce-mc-runner-list-0000000001")
	listed := httptest.NewRecorder()
	server.Handler().ServeHTTP(listed, ownerList)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), runnerID) ||
		strings.Contains(listed.Body.String(), candidate.PublicKey) || strings.Contains(listed.Body.String(), bindingSignature) || strings.Contains(listed.Body.String(), pairing.Code) {
		t.Fatalf("runner inventory leaked pairing material: %d %s", listed.Code, listed.Body.String())
	}

	replayRequest := signedMinecraftRunnerRequest(t, privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/pairing/redeem", redeemBody, "ffeeddccbbaa99887766554433221101")
	replay := httptest.NewRecorder()
	server.Handler().ServeHTTP(replay, replayRequest)
	if replay.Code != http.StatusForbidden || strings.Contains(replay.Body.String(), pairing.Code) {
		t.Fatalf("replayed runner pairing = %d %s", replay.Code, replay.Body.String())
	}

	for index, action := range []string{"pause", "resume", "revoke"} {
		request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
			"/api/v1/minecraft/runners/"+runnerID+"/"+action, nil, true,
			fmt.Sprintf("nonce-mc-runner-state-%08d", index+1))
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, request)
		want := `"state":"` + map[string]string{"pause": "paused", "resume": "active", "revoke": "revoked"}[action] + `"`
		if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), want) {
			t.Fatalf("runner %s = %d %s", action, result.Code, result.Body.String())
		}
	}
	resumed := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/minecraft/runners/"+runnerID+"/resume", nil, true, "nonce-mc-runner-resume-revoked-1")
	conflict := httptest.NewRecorder()
	server.Handler().ServeHTTP(conflict, resumed)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("revoked runner was resumed: %d %s", conflict.Code, conflict.Body.String())
	}

	audit, err := repository.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range audit {
		if strings.Contains(event.Target, pairing.Code) || strings.Contains(event.Target, candidate.PublicKey) || strings.Contains(event.Target, bindingSignature) {
			t.Fatalf("runner audit target contains secret or proof material: %#v", event)
		}
	}
}

func TestMinecraftRunnerPairingRequiresOwnerAndCSRF(t *testing.T) {
	admin, adminRepository, adminKey, adminCodec := newTestServer(t, "admin")
	defer adminRepository.Close()
	request := signedAPIRequest(t, adminCodec, adminKey, http.MethodGet, "/api/v1/minecraft/runners", nil, false,
		"nonce-mc-runner-admin-denied-0001")
	denied := httptest.NewRecorder()
	admin.Handler().ServeHTTP(denied, request)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("non-owner runner inventory = %d %s", denied.Code, denied.Body.String())
	}

	owner, ownerRepository, ownerKey, ownerCodec := newTestServer(t, "owner")
	defer ownerRepository.Close()
	body := []byte(`{"runnerId":"runner-no-csrf"}`)
	noCSRF := signedAPIRequest(t, ownerCodec, ownerKey, http.MethodPost, "/api/v1/minecraft/runners/pairings", body,
		false, "nonce-mc-runner-no-csrf-00001")
	response := httptest.NewRecorder()
	owner.Handler().ServeHTTP(response, noCSRF)
	if response.Code != http.StatusForbidden || strings.Contains(response.Body.String(), "pairingCode") {
		t.Fatalf("runner pairing without CSRF = %d %s", response.Code, response.Body.String())
	}
}

func TestMinecraftRunnerJSONRejectsDuplicatesUnknownFieldsAndOversize(t *testing.T) {
	t.Run("duplicate key", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodPost, "/pairing", strings.NewReader(`{"runnerId":"node-one","runnerId":"node-two"}`))
		var input minecraftRunnerPairingRequest
		if _, err := readMinecraftRunnerJSON(httptest.NewRecorder(), request, &input); err == nil {
			t.Fatal("duplicate JSON keys were accepted")
		}
	})
	t.Run("unknown field", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodPost, "/pairing", strings.NewReader(`{"runnerId":"node-one","extra":true}`))
		var input minecraftRunnerPairingRequest
		if _, err := readMinecraftRunnerJSON(httptest.NewRecorder(), request, &input); err == nil {
			t.Fatal("unknown JSON fields were accepted")
		}
	})
	t.Run("body cap", func(t *testing.T) {
		body := `{"runnerId":"` + strings.Repeat("a", maxMinecraftRunnerPairingBody) + `"}`
		request := httptest.NewRequest(http.MethodPost, "/pairing", strings.NewReader(body))
		var input minecraftRunnerPairingRequest
		if _, err := readMinecraftRunnerJSON(httptest.NewRecorder(), request, &input); err == nil {
			t.Fatal("oversized pairing JSON was accepted")
		}
	})
}

func TestMinecraftRunnerRequestSignatureBindsEscapedPathQueryPresenceAndBody(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now().UTC().Truncate(time.Second)
	requestID := "1234567890abcdef1234567890abcdef"
	body := []byte(`{"probe":true}`)
	target := "/api/v1/minecraft/runner/node/pairing/challenge?x=%2f"
	parsed, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	signed := minecraftremote.Request{Method: http.MethodPost, EscapedPath: parsed.EscapedPath(), RawQuery: parsed.RawQuery,
		QueryPresent: true, Timestamp: timestamp.Unix(), RequestID: requestID, Body: body}
	signature, err := minecraftremote.SignRequest(signed, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", strconv.FormatInt(timestamp.Unix(), 10))
	request.Header.Set("X-HomeOS-Runner-Signature", string(signature))
	if _, _, err := verifyMinecraftRunnerSignature(request, body, publicKey); err != nil {
		t.Fatalf("exact signed query was rejected: %v", err)
	}
	request.URL.RawQuery = "x=%2F"
	if _, _, err := verifyMinecraftRunnerSignature(request, body, publicKey); err == nil {
		t.Fatal("request with changed raw query passed the signature")
	}

	presenceTarget := "/api/v1/minecraft/runner/node/pairing/challenge?"
	presenceURL, err := url.Parse(presenceTarget)
	if err != nil {
		t.Fatal(err)
	}
	presenceProof := minecraftremote.Request{Method: http.MethodPost, EscapedPath: presenceURL.EscapedPath(),
		RawQuery: presenceURL.RawQuery, QueryPresent: presenceURL.ForceQuery, Timestamp: timestamp.Unix(), RequestID: requestID, Body: body}
	presenceSignature, err := minecraftremote.SignRequest(presenceProof, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	presenceRequest := httptest.NewRequest(http.MethodPost, presenceTarget, bytes.NewReader(body))
	presenceRequest.Header.Set("X-HomeOS-Request-ID", requestID)
	presenceRequest.Header.Set("X-HomeOS-Timestamp", strconv.FormatInt(timestamp.Unix(), 10))
	presenceRequest.Header.Set("X-HomeOS-Runner-Signature", string(presenceSignature))
	if _, _, err := verifyMinecraftRunnerSignature(presenceRequest, body, publicKey); err != nil {
		t.Fatalf("signed trailing-query request was rejected: %v", err)
	}
	presenceRequest.URL.ForceQuery = false
	if _, _, err := verifyMinecraftRunnerSignature(presenceRequest, body, publicKey); err == nil {
		t.Fatal("request with changed query-presence bit passed the signature")
	}

	pathRequest := signedMinecraftRunnerRequest(t, privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/node/pairing/challenge", body, requestID)
	pathRequest.URL.RawPath = "/api/v1/minecraft/runner/%6eode/pairing/challenge"
	if _, _, err := verifyMinecraftRunnerSignature(pathRequest, body, publicKey); err == nil {
		t.Fatal("request with changed escaped path passed the signature")
	}
}

func signedMinecraftRunnerRequest(t *testing.T, privateKey ed25519.PrivateKey, method, target string, body []byte, requestID string) *http.Request {
	t.Helper()
	parsed, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now().UTC().Truncate(time.Second)
	proof := minecraftremote.Request{Method: method, EscapedPath: parsed.EscapedPath(), RawQuery: parsed.RawQuery,
		QueryPresent: parsed.ForceQuery || parsed.RawQuery != "", Timestamp: timestamp.Unix(), RequestID: requestID, Body: body}
	signature, err := minecraftremote.SignRequest(proof, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, target, bytes.NewReader(body))
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", strconv.FormatInt(timestamp.Unix(), 10))
	request.Header.Set("X-HomeOS-Runner-Signature", string(signature))
	return request
}
