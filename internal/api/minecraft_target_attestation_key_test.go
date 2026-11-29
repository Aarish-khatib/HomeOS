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

	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

func TestMinecraftTargetAttestationKeyPinRequiresOwnerDeviceProofCSRFAndAuditsReplay(t *testing.T) {
	server, repository, devicePrivateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	now := time.Now().UTC().Truncate(time.Second)
	runnerID := "runner-attestation-east"
	registerMinecraftTargetAttestationTestRunner(t, repository, runnerID, now)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := store.MinecraftTargetAttestationFingerprint(publicKey)
	body, err := json.Marshal(minecraftTargetAttestationKeyRequest{
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), Fingerprint: fingerprint,
		Confirmation: "PIN " + runnerID + " " + fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/minecraft/runners/" + runnerID + "/target-attestation-key"
	idempotency := "minecraft-target-key-pin-idempotency-0001"
	request := signedAPIRequest(t, codec, devicePrivateKey, http.MethodPut, path, body, true,
		"aabbccddeeff00112233445566778899", idempotency)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("pin response = %d %s headers=%v", response.Code, response.Body.String(), response.Header())
	}
	var pin minecraftTargetAttestationKeyResponse
	if err := json.Unmarshal(response.Body.Bytes(), &pin); err != nil || pin.RunnerID != runnerID || pin.Fingerprint != fingerprint ||
		pin.KeyID != store.MinecraftTargetAttestationKeyID(publicKey) || pin.Replayed {
		t.Fatalf("pin response payload = %#v err=%v", pin, err)
	}
	replay := httptest.NewRecorder()
	server.Handler().ServeHTTP(replay, signedAPIRequest(t, codec, devicePrivateKey, http.MethodPut, path, body, true,
		"bbccddeeff0011223344556677889900", idempotency))
	if replay.Code != http.StatusOK || !strings.Contains(replay.Body.String(), `"replayed":true`) {
		t.Fatalf("pin replay = %d %s", replay.Code, replay.Body.String())
	}
	get := signedAPIRequest(t, codec, devicePrivateKey, http.MethodGet, path, nil, false, "ffeeddccbbaa99887766554433221100")
	keyView := httptest.NewRecorder()
	server.Handler().ServeHTTP(keyView, get)
	if keyView.Code != http.StatusOK || !strings.Contains(keyView.Body.String(), base64.RawURLEncoding.EncodeToString(publicKey)) {
		t.Fatalf("pinned public key read = %d %s", keyView.Code, keyView.Body.String())
	}

	events, err := repository.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	pinAuditCount := 0
	for _, event := range events {
		if event.Action == "minecraft.target_attestation_key.pin" && event.Target == runnerID && event.Result == "success" {
			pinAuditCount++
		}
	}
	if pinAuditCount != 1 {
		t.Fatalf("successful pin audit count=%d; want one", pinAuditCount)
	}
}

func TestMinecraftTargetAttestationKeyPinRejectsFingerprintCSRFAndNonOwner(t *testing.T) {
	runnerID := "runner-attestation-east"
	server, repository, devicePrivateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	registerMinecraftTargetAttestationTestRunner(t, repository, runnerID, time.Now().UTC())
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/minecraft/runners/" + runnerID + "/target-attestation-key"
	badBody, _ := json.Marshal(minecraftTargetAttestationKeyRequest{PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
		Fingerprint: "SHA256:" + strings.Repeat("0", 64), Confirmation: "incorrect"})
	badFingerprint := httptest.NewRecorder()
	server.Handler().ServeHTTP(badFingerprint, signedAPIRequest(t, codec, devicePrivateKey, http.MethodPut, path,
		badBody, true, "00112233445566778899aabbccddeeff", "minecraft-target-key-bad-fingerprint-001"))
	if badFingerprint.Code != http.StatusBadRequest || !strings.Contains(badFingerprint.Body.String(), "target_fingerprint_mismatch") {
		t.Fatalf("bad fingerprint response = %d %s", badFingerprint.Code, badFingerprint.Body.String())
	}
	goodFingerprint := store.MinecraftTargetAttestationFingerprint(publicKey)
	wrongPhraseBody, _ := json.Marshal(minecraftTargetAttestationKeyRequest{PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
		Fingerprint: goodFingerprint, Confirmation: "not the exact target fingerprint confirmation"})
	wrongPhrase := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongPhrase, signedAPIRequest(t, codec, devicePrivateKey, http.MethodPut, path,
		wrongPhraseBody, true, "30112233445566778899aabbccddeeff", "minecraft-target-key-wrong-phrase-01"))
	if wrongPhrase.Code != http.StatusBadRequest || !strings.Contains(wrongPhrase.Body.String(), "invalid_target_attestation_confirmation") {
		t.Fatalf("incorrect confirmation phrase = %d %s", wrongPhrase.Code, wrongPhrase.Body.String())
	}
	goodBody, _ := json.Marshal(minecraftTargetAttestationKeyRequest{PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
		Fingerprint: goodFingerprint, Confirmation: "PIN " + runnerID + " " + goodFingerprint})
	missingDeviceProof := signedAPIRequest(t, codec, devicePrivateKey, http.MethodPut, path,
		goodBody, true, "40112233445566778899aabbccddeeff", "minecraft-target-key-no-device-proof-01")
	missingDeviceProof.Header.Del("X-HomeOS-Device-Signature")
	missingProofResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(missingProofResponse, missingDeviceProof)
	if missingProofResponse.Code < http.StatusBadRequest {
		t.Fatalf("pin without device proof = %d %s", missingProofResponse.Code, missingProofResponse.Body.String())
	}
	noCSRF := httptest.NewRecorder()
	server.Handler().ServeHTTP(noCSRF, signedAPIRequest(t, codec, devicePrivateKey, http.MethodPut, path,
		goodBody, false, "10112233445566778899aabbccddeeff", "minecraft-target-key-no-csrf-0000001"))
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("pin without CSRF = %d %s", noCSRF.Code, noCSRF.Body.String())
	}

	admin, adminRepository, adminPrivateKey, adminCodec := newTestServer(t, "admin")
	defer adminRepository.Close()
	forbidden := httptest.NewRecorder()
	admin.Handler().ServeHTTP(forbidden, signedAPIRequest(t, adminCodec, adminPrivateKey, http.MethodPut, path,
		goodBody, true, "20112233445566778899aabbccddeeff", "minecraft-target-key-admin-denied-01"))
	if forbidden.Code != http.StatusForbidden || !strings.Contains(forbidden.Body.String(), "owner_required") {
		t.Fatalf("non-owner pin = %d %s", forbidden.Code, forbidden.Body.String())
	}
}

func registerMinecraftTargetAttestationTestRunner(t *testing.T, repository *store.Store, runnerID string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	code := make([]byte, 32)
	if _, err := rand.Read(code); err != nil {
		t.Fatal(err)
	}
	codeHashBytes := sha256.Sum256(code)
	codeHash := hex.EncodeToString(codeHashBytes[:])
	if _, err := repository.IssueMinecraftRunnerPairing(ctx, "user-1", runnerID, codeHash,
		now.Add(store.MinecraftRunnerPairingLifetime), now, store.AuditEvent{RequestID: "issue-attestation-test-runner", ActorSubject: "user-1",
			DeviceID: "device-1", Action: "minecraft.runner.pairing.issue", Target: runnerID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	agePair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer agePair.Clear()
	binding, err := minecraftremote.NewAgeRecipientBinding(runnerID, agePair.KeyID(), agePair.Recipient(), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	bindingSignature, err := minecraftremote.SignAgeRecipientBinding(binding, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	registration := store.MinecraftRunnerRegistration{ID: runnerID, PublicKey: publicKey, AgeBinding: binding, AgeBindingSignature: bindingSignature}
	challenge, err := minecraftremote.NewAgeRecipientChallenge(binding, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.BindMinecraftRunnerPairingChallenge(ctx, codeHash, registration, challenge, now,
		store.AuditEvent{RequestID: "challenge-attestation-test-runner", DeviceID: runnerID,
			Action: "minecraft.runner.pairing.challenge", Target: runnerID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	proof, err := minecraftremote.RespondToAgeRecipientChallenge(challenge, binding, agePair.SecretIdentity(), privateKey, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.RedeemMinecraftRunnerPairing(ctx, codeHash, registration, proof, now.Add(time.Second),
		store.AuditEvent{RequestID: "redeem-attestation-test-runner", DeviceID: runnerID,
			Action: "minecraft.runner.pairing.redeem", Target: runnerID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
}
