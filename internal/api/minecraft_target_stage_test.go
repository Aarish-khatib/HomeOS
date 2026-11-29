package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftTargetStageTestRepository struct {
	Repository
	runnerID string
	owner    string
	runnerPK ed25519.PublicKey
	targetPK ed25519.PublicKey
	job      store.MinecraftPlacementJob
	keyCalls int
	commits  int
	request  store.MinecraftTargetStageCommitRequest
}

func (r *minecraftTargetStageTestRepository) GetMinecraftRunnerForNodeRequest(_ context.Context, runnerID string) (store.MinecraftRunnerAuthentication, error) {
	if runnerID != r.runnerID {
		return store.MinecraftRunnerAuthentication{}, store.ErrMinecraftRunnerUnavailable
	}
	return store.MinecraftRunnerAuthentication{RunnerID: runnerID, OwnerSubject: r.owner,
		PublicKey: r.runnerPK, SigningKeyID: minecraftremote.Ed25519KeyID(r.runnerPK), State: "active"}, nil
}

func (r *minecraftTargetStageTestRepository) GetMinecraftTargetAttestationKey(_ context.Context, owner, runner string) (store.MinecraftTargetAttestationKey, error) {
	r.keyCalls++
	if owner != r.owner || runner != r.runnerID {
		return store.MinecraftTargetAttestationKey{}, store.ErrMinecraftTargetAttestationUnavailable
	}
	return store.MinecraftTargetAttestationKey{OwnerSubject: owner, RunnerID: runner, PublicKey: r.targetPK,
		KeyID: minecraftremote.Ed25519KeyID(r.targetPK)}, nil
}

func (r *minecraftTargetStageTestRepository) CommitMinecraftTargetStage(_ context.Context,
	request store.MinecraftTargetStageCommitRequest, _ time.Time) (store.MinecraftPlacementJob, bool, error) {
	r.commits++
	r.request = request
	return r.job, false, nil
}

func TestMinecraftTargetStageReceiptIsPinnedAndAdvancesOnlyAfterTransactionalCommit(t *testing.T) {
	server, database, _, _ := newTestServer(t, "owner")
	defer database.Close()
	runnerPublic, runnerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(runnerPrivate)
	targetPublic, targetPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(targetPrivate)
	runnerID, transferID := "runner-stage", strings.Repeat("a", 32)
	envelope := makeMinecraftTargetStageTestEnvelope(t, targetPrivate, runnerID, transferID)
	placement := minecraftremote.Placement{OwnerID: envelope.Receipt.OwnerID, ProfileID: envelope.Receipt.ProfileID,
		ActiveLocation: minecraftremote.LocationLocal, TargetID: runnerID, RuntimeState: minecraftremote.RuntimeStopped,
		Phase: minecraftremote.PhaseTargetStaged, Epoch: envelope.Receipt.PlacementEpoch, Revision: 6,
		BackupID: envelope.Receipt.SourceBackupID, BackupSHA256: envelope.Receipt.SourceBackupSHA256,
		BackupBytes: envelope.Receipt.SourceBackupBytes, JobKind: minecraftremote.JobOffload, JobID: envelope.Receipt.PlacementJobID}
	job := store.MinecraftPlacementJob{ID: strings.Repeat("f", 32), ProfileID: envelope.Receipt.ProfileID,
		RequestID: strings.Repeat("1", 32), Action: string(minecraftremote.ActionTargetStaged), State: "active",
		PlacementJobID: envelope.Receipt.PlacementJobID, PlacementJobKind: minecraftremote.JobOffload,
		ResultPlacement: placement}
	repository := &minecraftTargetStageTestRepository{Repository: server.repo, runnerID: runnerID, owner: "owner",
		runnerPK: runnerPublic, targetPK: targetPublic, job: job}
	server.repo = repository
	body, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/minecraft/runner/" + runnerID + "/transfers/" + transferID + "/stage-receipt"
	request := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodPost, path, body, strings.Repeat("2", 32))
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || repository.keyCalls != 1 || repository.commits != 1 ||
		!strings.Contains(response.Body.String(), `"phase":"target-staged"`) ||
		repository.request.Proof.RunnerID != runnerID || repository.request.Proof.RequestID != strings.Repeat("2", 32) ||
		repository.request.Proof.SignedAt.IsZero() || repository.request.Receipt != envelope {
		t.Fatalf("target-stage response=%d key lookups=%d commits=%d body=%s request=%#v",
			response.Code, repository.keyCalls, repository.commits, response.Body.String(), repository.request)
	}
}

func TestMinecraftTargetStageReceiptRejectsInvalidTargetSignatureBeforeCommit(t *testing.T) {
	server, database, _, _ := newTestServer(t, "owner")
	defer database.Close()
	runnerPublic, runnerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(runnerPrivate)
	targetPublic, targetPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(targetPrivate)
	runnerID, transferID := "runner-stage", strings.Repeat("a", 32)
	envelope := makeMinecraftTargetStageTestEnvelope(t, targetPrivate, runnerID, transferID)
	envelope.Signature = strings.Repeat("A", 86)
	repository := &minecraftTargetStageTestRepository{Repository: server.repo, runnerID: runnerID, owner: "owner",
		runnerPK: runnerPublic, targetPK: targetPublic}
	server.repo = repository
	body, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/minecraft/runner/" + runnerID + "/transfers/" + transferID + "/stage-receipt"
	request := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodPost, path, body, strings.Repeat("3", 32))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || repository.keyCalls != 1 || repository.commits != 0 {
		t.Fatalf("bad target signature response=%d key lookups=%d commits=%d body=%s",
			response.Code, repository.keyCalls, repository.commits, response.Body.String())
	}
}

func makeMinecraftTargetStageTestEnvelope(t *testing.T, privateKey ed25519.PrivateKey,
	runnerID, transferID string) minecraftremote.MinecraftTargetStageReceiptEnvelope {
	t.Helper()
	keyID := minecraftremote.Ed25519KeyID(privateKey.Public().(ed25519.PublicKey))
	receipt := minecraftremote.MinecraftTargetStageReceipt{Version: minecraftremote.MinecraftTargetStageReceiptRuntimeVersion, Purpose: minecraftremote.MinecraftTargetStagePurpose,
		KeyID: keyID, OwnerID: strings.Repeat("b", 32), ProfileID: "paper-main", TargetID: runnerID,
		PlacementJobID: strings.Repeat("c", 32), PlacementEpoch: 2, TransferID: transferID, ManifestID: transferID,
		ManifestDigest: strings.Repeat("d", 64), SourceBackupID: strings.Repeat("e", 32),
		SourceBackupSHA256: strings.Repeat("f", 64), SourceBackupBytes: 4096,
		SoftwareFamily: "paper", GameVersion: "1.21.4", SoftwareVersion: "paper-build-1", JavaMajor: 21,
		LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("a", 64),
		CandidateID: "target-" + strings.Repeat("1", 24), CandidateTreeSHA256: strings.Repeat("2", 64),
		CandidateState: "installing", IssuedAtUnix: time.Now().Unix()}
	canonical, err := minecraftremote.CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil {
		t.Fatalf("canonical target-stage receipt: %v", err)
	}
	signature := ed25519.Sign(privateKey, canonical)
	return minecraftremote.MinecraftTargetStageReceiptEnvelope{Receipt: receipt,
		Signature: base64.RawURLEncoding.EncodeToString(signature)}
}
