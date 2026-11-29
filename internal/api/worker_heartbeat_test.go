package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/store"
)

func TestWorkerHeartbeatUpdatesLastSeenAndRejectsReplay(t *testing.T) {
	server, repository, _, _ := newTestServer(t, "owner")
	defer repository.Close()
	worker, privateKey := enrollHeartbeatWorker(t, repository, "user-1", "heartbeat-main")
	timestamp := time.Now().UTC().Truncate(time.Second)
	requestID := "heartbeat-main-request-0001"
	first := doWorkerHeartbeat(t, server, privateKey, worker.ID, requestID, timestamp, nil)
	if first.Code != http.StatusNoContent {
		t.Fatalf("valid heartbeat status=%d body=%s", first.Code, first.Body.String())
	}
	workers, err := repository.ListWorkers(context.Background(), "user-1")
	if err != nil || len(workers) != 1 || workers[0].LastSeenAt == nil || workers[0].LastSeenAt.Before(timestamp) {
		t.Fatalf("owner-visible heartbeat record = %#v, %v", workers, err)
	}
	replay := doWorkerHeartbeat(t, server, privateKey, worker.ID, requestID, timestamp, nil)
	if replay.Code != http.StatusUnauthorized || replay.Body.String() != firstAuthFailureBody() {
		t.Fatalf("replayed heartbeat response=%d %s", replay.Code, replay.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if strings.HasPrefix(event.Action, "worker.heartbeat") {
			t.Fatalf("heartbeat wrote an audit row: %#v", event)
		}
	}
}

func TestWorkerHeartbeatRejectsWrongKeyDeviceProofAndMalformedBody(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	worker, privateKey := enrollHeartbeatWorker(t, repository, "user-1", "heartbeat-key-owner")
	other, _ := enrollHeartbeatWorker(t, repository, "user-1", "heartbeat-key-other")
	timestamp := time.Now().UTC().Truncate(time.Second)
	wrongKey := doWorkerHeartbeat(t, server, privateKey, other.ID, "heartbeat-wrong-key-request-01", timestamp, nil)
	if wrongKey.Code != http.StatusUnauthorized || wrongKey.Body.String() != firstAuthFailureBody() {
		t.Fatalf("cross-worker proof response=%d %s", wrongKey.Code, wrongKey.Body.String())
	}
	oldTime := timestamp.Add(-2 * time.Minute)
	oldProof := doWorkerHeartbeat(t, server, privateKey, worker.ID, "heartbeat-expired-proof-request-1", oldTime, nil)
	if oldProof.Code != http.StatusUnauthorized || oldProof.Body.String() != firstAuthFailureBody() {
		t.Fatalf("expired proof response=%d %s", oldProof.Code, oldProof.Body.String())
	}
	badSignatureRequest := signedHeartbeatRequest(t, privateKey, worker.ID, "heartbeat-tampered-signature-001", timestamp, nil)
	badSignatureRequest.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)))
	badSignature := httptest.NewRecorder()
	server.Handler().ServeHTTP(badSignature, badSignatureRequest)
	if badSignature.Code != http.StatusUnauthorized || badSignature.Body.String() != firstAuthFailureBody() {
		t.Fatalf("bad signature response=%d %s", badSignature.Code, badSignature.Body.String())
	}
	malformed := doWorkerHeartbeat(t, server, privateKey, worker.ID, "heartbeat-nonempty-body-request-1", timestamp, []byte("x"))
	if malformed.Code != http.StatusBadRequest {
		t.Fatalf("nonempty body status=%d body=%s", malformed.Code, malformed.Body.String())
	}
	ownerProof := httptest.NewRecorder()
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost, heartbeatTarget(worker.ID), nil, true, "heartbeat-owner-device-proof-001")
	server.Handler().ServeHTTP(ownerProof, request)
	if ownerProof.Code != http.StatusUnauthorized || ownerProof.Body.String() != firstAuthFailureBody() {
		t.Fatalf("household device proof response=%d %s", ownerProof.Code, ownerProof.Body.String())
	}
}

func TestWorkerHeartbeatRejectsPausedRevokedAndDisabledOwner(t *testing.T) {
	server, repository, _, _ := newTestServer(t, "owner")
	defer repository.Close()
	paused, pausedKey := enrollHeartbeatWorker(t, repository, "user-1", "heartbeat-paused")
	setWorkerHeartbeatState(t, repository, paused.ID, "paused")
	pausedResult := doWorkerHeartbeat(t, server, pausedKey, paused.ID, "heartbeat-paused-request-0001", time.Now().UTC().Truncate(time.Second), nil)
	if pausedResult.Code != http.StatusUnauthorized || pausedResult.Body.String() != firstAuthFailureBody() {
		t.Fatalf("paused worker response=%d %s", pausedResult.Code, pausedResult.Body.String())
	}
	revoked, revokedKey := enrollHeartbeatWorker(t, repository, "user-1", "heartbeat-revoked")
	setWorkerHeartbeatState(t, repository, revoked.ID, "revoked")
	revokedResult := doWorkerHeartbeat(t, server, revokedKey, revoked.ID, "heartbeat-revoked-request-01", time.Now().UTC().Truncate(time.Second), nil)
	if revokedResult.Code != http.StatusUnauthorized || revokedResult.Body.String() != firstAuthFailureBody() {
		t.Fatalf("revoked worker response=%d %s", revokedResult.Code, revokedResult.Body.String())
	}
	active, activeKey := enrollHeartbeatWorker(t, repository, "user-1", "heartbeat-disabled-owner")
	if err := repository.PutUser(context.Background(), store.User{Subject: "user-1", DisplayName: "Disabled", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	disabled := doWorkerHeartbeat(t, server, activeKey, active.ID, "heartbeat-disabled-owner-request-01", time.Now().UTC().Truncate(time.Second), nil)
	if disabled.Code != http.StatusUnauthorized || disabled.Body.String() != firstAuthFailureBody() {
		t.Fatalf("disabled owner response=%d %s", disabled.Code, disabled.Body.String())
	}
}

func TestWorkerHeartbeatMutationFailureRollsBackReplayRecord(t *testing.T) {
	server, repository, _, _ := newTestServer(t, "owner")
	defer repository.Close()
	worker, privateKey := enrollHeartbeatWorker(t, repository, "user-1", "heartbeat-atomic")
	failing := &apiWorkerHeartbeatFailRepository{Repository: server.repo, fail: true}
	server.repo = failing
	timestamp := time.Now().UTC().Truncate(time.Second)
	requestID := "heartbeat-atomic-api-request-001"
	failed := doWorkerHeartbeat(t, server, privateKey, worker.ID, requestID, timestamp, nil)
	if failed.Code != http.StatusServiceUnavailable {
		t.Fatalf("injected heartbeat failure status=%d body=%s", failed.Code, failed.Body.String())
	}
	failing.fail = false
	retry := doWorkerHeartbeat(t, server, privateKey, worker.ID, requestID, timestamp, nil)
	if retry.Code != http.StatusNoContent {
		t.Fatalf("retry after atomic rollback status=%d body=%s", retry.Code, retry.Body.String())
	}
}

type apiWorkerHeartbeatFailRepository struct {
	Repository
	fail bool
}

func (r *apiWorkerHeartbeatFailRepository) RecordWorkerHeartbeat(ctx context.Context, workerID, requestID string, now time.Time) error {
	if r.fail {
		return errors.New("injected heartbeat repository failure")
	}
	return r.Repository.RecordWorkerHeartbeat(ctx, workerID, requestID, now)
}

func enrollHeartbeatWorker(t *testing.T, repository *store.Store, ownerSubject, workerID string) (store.Worker, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	code := "heartbeat-pairing-" + workerID
	hashBytes := sha256.Sum256([]byte(code))
	hash := hex.EncodeToString(hashBytes[:])
	issueEvent := store.AuditEvent{RequestID: "heartbeat-pair-issue-" + workerID, ActorSubject: ownerSubject, Action: "worker.pairing.issue", Target: workerID, Result: "success"}
	if err := repository.CreateWorkerPairing(context.Background(), ownerSubject, workerID, hash, time.Now().Add(store.WorkerPairingLifetime), issueEvent); err != nil {
		t.Fatalf("create worker pairing: %v", err)
	}
	worker, err := repository.RedeemWorkerPairing(context.Background(), hash, store.Worker{
		ID: workerID, PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), Label: "Heartbeat test", Platform: "linux", Capabilities: []string{"cpu.word-count"},
	}, store.AuditEvent{RequestID: "heartbeat-pair-redeem-" + workerID, DeviceID: workerID, Action: "worker.pairing.redeem", Target: workerID, Result: "success"})
	if err != nil {
		t.Fatalf("redeem worker pairing: %v", err)
	}
	return worker, privateKey
}

func setWorkerHeartbeatState(t *testing.T, repository *store.Store, workerID, state string) {
	t.Helper()
	_, err := repository.SetWorkerState(context.Background(), "user-1", workerID, state, store.AuditEvent{
		RequestID: "heartbeat-state-request-" + workerID, ActorSubject: "user-1", Action: "worker." + state, Target: workerID, Result: "success",
	})
	if err != nil {
		t.Fatal(err)
	}
}

func doWorkerHeartbeat(t *testing.T, server *Server, key ed25519.PrivateKey, workerID, requestID string, issuedAt time.Time, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, signedHeartbeatRequest(t, key, workerID, requestID, issuedAt, body))
	return result
}

func signedHeartbeatRequest(t *testing.T, key ed25519.PrivateKey, workerID, requestID string, issuedAt time.Time, body []byte) *http.Request {
	t.Helper()
	target := heartbeatTarget(workerID)
	timestamp := issuedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
	payload, err := auth.DeviceProofPayload(http.MethodPost, target, requestID, issuedAt.UTC().Truncate(time.Second), body)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(string(body)))
	request.Header.Set("X-HomeOS-Request-ID", requestID)
	request.Header.Set("X-HomeOS-Timestamp", timestamp)
	request.Header.Set("X-HomeOS-Device-Signature", base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload)))
	return request
}

func heartbeatTarget(workerID string) string { return "/api/v1/worker/" + workerID + "/heartbeat" }

func firstAuthFailureBody() string {
	return "{\"error\":\"worker_authentication_failed\",\"message\":\"Worker authentication failed\"}\n"
}
