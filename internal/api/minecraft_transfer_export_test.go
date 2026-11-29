package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"homeos/internal/auth"
	"homeos/internal/hostrpc"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftExportTestRepository struct {
	Repository
	placement minecraftremote.Placement
	runner    store.MinecraftRunner
	intent    store.MinecraftTransferExportIntent
	transfer  store.MinecraftTransfer
	proof     store.MinecraftRunnerAuthentication
	lookups   int
	metadata  json.RawMessage
	signature string
}

func (r *minecraftExportTestRepository) GetMinecraftPlacement(_ context.Context, owner, profile string) (minecraftremote.Placement, error) {
	if owner != r.runner.OwnerSubject || profile != r.placement.ProfileID {
		return minecraftremote.Placement{}, store.ErrMinecraftPlacementNotFound
	}
	return r.placement, nil
}

func (r *minecraftExportTestRepository) GetMinecraftRunner(_ context.Context, owner, runnerID string) (store.MinecraftRunner, error) {
	if owner != r.runner.OwnerSubject || runnerID != r.runner.ID {
		return store.MinecraftRunner{}, store.ErrMinecraftRunnerUnavailable
	}
	return r.runner, nil
}

func (r *minecraftExportTestRepository) ListMinecraftPlacementJobs(_ context.Context, owner, profile string, _ int) ([]store.MinecraftPlacementJob, error) {
	if owner != r.runner.OwnerSubject || profile != r.placement.ProfileID {
		return nil, store.ErrMinecraftPlacementNotFound
	}
	return nil, nil
}

func (r *minecraftExportTestRepository) LookupMinecraftTransferExportIntent(_ context.Context, owner, device, profile, key, digest string) (store.MinecraftTransferExportIntent, error) {
	r.lookups++
	if r.intent.TransferID == "" {
		return store.MinecraftTransferExportIntent{}, store.ErrMinecraftTransferNotFound
	}
	if owner != r.intent.OwnerSubject || device != r.intent.DeviceID || profile != r.intent.ProfileID || key != r.intent.RequestKey || digest != r.intent.RequestDigest {
		return store.MinecraftTransferExportIntent{}, store.ErrMinecraftTransferConflict
	}
	return r.intent, nil
}

func (r *minecraftExportTestRepository) CreateOrReplayMinecraftTransferExportIntent(_ context.Context, request store.MinecraftTransferExportIntentRequest, _ time.Time) (store.MinecraftTransferExportIntent, bool, error) {
	if r.intent.TransferID != "" {
		return r.intent, true, nil
	}
	r.intent = store.MinecraftTransferExportIntent{TransferID: request.TransferID, OwnerSubject: request.OwnerSubject, DeviceID: request.DeviceID,
		RunnerID: request.RunnerID, ProfileID: request.ProfileID, PlacementJobID: request.PlacementJobID,
		ExpectedRevision: request.ExpectedRevision, WorkloadEpoch: request.WorkloadEpoch, ManifestID: request.ManifestID,
		ManifestSHA256: request.ManifestSHA256, ManifestJSON: append(json.RawMessage(nil), request.ManifestJSON...),
		ManifestSignature: request.ManifestSignature, BackupID: request.BackupID, BackupSHA256: request.BackupSHA256,
		BackupBytes: request.BackupBytes, RequestID: request.RequestID, RequestKey: request.RequestKey, RequestDigest: request.RequestDigest,
		State: store.MinecraftTransferExportIntentRequested}
	return r.intent, false, nil
}

func (r *minecraftExportTestRepository) MarkMinecraftTransferExportCiphertextPrepared(_ context.Context, request store.MinecraftTransferExportIntentPreparedRequest, _ time.Time) (store.MinecraftTransferExportIntent, bool, error) {
	if r.intent.TransferID != request.TransferID || r.intent.RequestDigest != request.RequestDigest {
		return store.MinecraftTransferExportIntent{}, false, store.ErrMinecraftTransferConflict
	}
	r.intent.State = store.MinecraftTransferExportIntentCiphertextPrepared
	r.intent.CiphertextSHA256, r.intent.CiphertextBytes = request.CiphertextSHA256, request.CiphertextBytes
	return r.intent, false, nil
}

func (r *minecraftExportTestRepository) CreateMinecraftTransfer(_ context.Context, request store.MinecraftTransferCreateRequest, now time.Time) (store.MinecraftTransfer, bool, error) {
	r.transfer = store.MinecraftTransfer{ID: request.TransferID, OwnerSubject: request.OwnerSubject, RunnerID: request.RunnerID,
		ProfileID: request.ProfileID, PlacementJobID: request.PlacementJobID, PlacementJobKind: request.PlacementJobKind,
		WorkloadEpoch: request.WorkloadEpoch, Direction: request.Direction, ManifestID: request.ManifestID,
		ManifestSHA256: request.ManifestSHA256, BackupID: request.BackupID, BackupSHA256: request.BackupSHA256,
		BackupBytes: request.BackupBytes, CiphertextSHA256: request.CiphertextSHA256, CiphertextBytes: request.CiphertextBytes,
		ExpectedChunkCount: (request.CiphertextBytes + uint64(minecraftremote.TransferChunkSize) - 1) / uint64(minecraftremote.TransferChunkSize),
		State:              store.MinecraftTransferActive, CreatedAt: now, UpdatedAt: now}
	r.intent.State = store.MinecraftTransferExportIntentPublished
	r.metadata = append(json.RawMessage(nil), r.intent.ManifestJSON...)
	r.signature = r.intent.ManifestSignature
	return r.transfer, false, nil
}

func (r *minecraftExportTestRepository) GetMinecraftTransfer(_ context.Context, owner, profile, transferID string) (store.MinecraftTransfer, error) {
	if owner != r.transfer.OwnerSubject || profile != r.transfer.ProfileID || transferID != r.transfer.ID {
		return store.MinecraftTransfer{}, store.ErrMinecraftTransferNotFound
	}
	return r.transfer, nil
}

func (r *minecraftExportTestRepository) GetMinecraftRunnerForNodeRequest(_ context.Context, runnerID string) (store.MinecraftRunnerAuthentication, error) {
	if runnerID != r.proof.RunnerID || r.proof.State != "active" {
		return store.MinecraftRunnerAuthentication{}, store.ErrMinecraftRunnerUnavailable
	}
	return r.proof, nil
}

func (r *minecraftExportTestRepository) ReadMinecraftTransferExportManifest(_ context.Context, request store.MinecraftTransferManifestReadRequest, _ time.Time) (json.RawMessage, string, error) {
	if request.ID != r.transfer.ID || request.Proof.RunnerID != r.runner.ID || request.Proof.RequestID == "" {
		return nil, "", store.ErrMinecraftTransferNotFound
	}
	return append(json.RawMessage(nil), r.metadata...), r.signature, nil
}

type minecraftExportTestHost struct {
	*apiMinecraftRemoteStopGateHost
	metadata      hostrpc.MinecraftPlacementBackupResult
	metadataErr   error
	streamErr     error
	transferKey   ed25519.PrivateKey
	runnerPublic  ed25519.PublicKey
	metadataCalls int
	streamCalls   int
}

func (h *minecraftExportTestHost) CallMinecraftPlacementBackupMetadata(_ context.Context, open hostrpc.MinecraftPlacementBackupOpen, requestID string) (hostrpc.MinecraftPlacementBackupResult, error) {
	h.metadataCalls++
	if requestID == "" || open.ProfileID != h.metadata.ProfileID || open.BackupID != h.metadata.BackupID || open.SHA256 != h.metadata.SHA256 ||
		open.SizeBytes != h.metadata.SizeBytes || open.PlacementJobID == "" || open.TargetID == "" || open.PlacementEpoch == 0 {
		return hostrpc.MinecraftPlacementBackupResult{}, errors.New("unexpected Minecraft backup binding")
	}
	return h.metadata, h.metadataErr
}

func (h *minecraftExportTestHost) CallMinecraftTransferManifestSignature(_ context.Context, value minecraftremote.TransferManifest, publicKey ed25519.PublicKey, requestID string) (string, error) {
	if requestID == "" || len(publicKey) != ed25519.PublicKeySize || !bytes.Equal(publicKey, h.transferKey.Public().(ed25519.PublicKey)) {
		return "", errors.New("unexpected manifest signing request")
	}
	return minecraftremote.SignTransferManifest(value, h.transferKey)
}

func (h *minecraftExportTestHost) StreamMinecraftPlacementBackup(_ context.Context, value minecraftremote.TransferManifest, signature string,
	binding minecraftremote.AgeRecipientBinding, bindingSignature string, manifestPublicKey, runnerPublicKey ed25519.PublicKey,
	requestID string) (hostrpc.MinecraftPlacementBackupResult, io.ReadCloser, error) {
	h.streamCalls++
	if h.streamErr != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, h.streamErr
	}
	if requestID == "" || !bytes.Equal(runnerPublicKey, h.runnerPublic) ||
		minecraftremote.VerifyTransferManifest(value, signature, manifestPublicKey, value) != nil ||
		minecraftremote.VerifyAgeRecipientBinding(binding, bindingSignature, runnerPublicKey) != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("invalid stream binding")
	}
	return h.metadata, io.NopCloser(bytes.NewReader([]byte("opaque encrypted bytes"))), nil
}

type minecraftExportTestArtifacts struct {
	data      []byte
	sha256    string
	prepare   int
	verify    int
	promote   int
	verifyErr error
}

func (a *minecraftExportTestArtifacts) PrepareEncryptedArtifact(_ string, reader io.Reader) (uint64, string, error) {
	a.prepare++
	data, err := io.ReadAll(reader)
	if err != nil {
		return 0, "", err
	}
	a.data = data
	digest := sha256.Sum256(data)
	a.sha256 = hex.EncodeToString(digest[:])
	return uint64(len(data)), a.sha256, nil
}

func (*minecraftExportTestArtifacts) PutChunk(minecraftremote.TransferArtifactMetadata, []byte) (bool, error) {
	return false, errors.New("unexpected chunk write in export test")
}

func (a *minecraftExportTestArtifacts) VerifyPreparedArtifact(metadata minecraftremote.TransferArtifactMetadata) error {
	a.verify++
	if a.verifyErr != nil {
		return a.verifyErr
	}
	if metadata.TransferID == "" || metadata.TotalBytes != uint64(len(a.data)) || metadata.SHA256 != a.sha256 || metadata.ExpectedChunkCount == 0 {
		return minecraftremote.ErrTransferArtifactStoreConflict
	}
	return nil
}

func (a *minecraftExportTestArtifacts) PromotePreparedArtifact(metadata minecraftremote.TransferArtifactMetadata) (bool, error) {
	a.promote++
	return false, a.VerifyPreparedArtifact(metadata)
}

func TestMinecraftPlacementBackupExportPublishesAndRecoversExactRetry(t *testing.T) {
	server, database, ownerKey, codec := newTestServer(t, "owner")
	defer database.Close()
	placement := minecraftExportStagingTargetPlacement(t)
	runner, runnerPrivate, runnerAge := minecraftExportRunner(t, placement.TargetID)
	defer clear(runnerPrivate)
	defer runnerAge.Clear()
	transferPublic, transferPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(transferPrivate)
	server.minecraftTransferSigningPublicKey = transferPublic
	host := &minecraftExportTestHost{apiMinecraftRemoteStopGateHost: &apiMinecraftRemoteStopGateHost{
		state: hostrpc.MinecraftPlacementGateProjection(placement), failRevision: map[uint64]int{},
		profileOutput: apiServerProfileOutput(t, placement.ProfileID, placement.ProfileID)},
		metadata: hostrpc.MinecraftPlacementBackupResult{BackupID: placement.BackupID, SHA256: placement.BackupSHA256,
			SizeBytes: placement.BackupBytes, ProfileID: placement.ProfileID, HearthsideBuild: "1.0.0-rc.43", Family: "paper",
			GameVersion: "1.21.4", SoftwareVersion: "paper-build-1", JavaMajor: 21, LaunchKind: "jar",
			Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("a", 64)}, transferKey: transferPrivate, runnerPublic: runner.PublicKey}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	artifacts := &minecraftExportTestArtifacts{}
	server.minecraftTransferArtifacts = artifacts
	repository := &minecraftExportTestRepository{Repository: server.repo, placement: placement, runner: runner,
		proof: store.MinecraftRunnerAuthentication{RunnerID: runner.ID, OwnerSubject: runner.OwnerSubject, PublicKey: runner.PublicKey,
			SigningKeyID: runner.SigningKeyID, AgeBinding: runner.AgeBinding, State: runner.State}}
	server.repo = repository
	body := minecraftTransferExportBody(placement)
	requestID := "nonce-minecraft-transfer-export-first-0001"
	key := "minecraft-transfer-export-idempotency-0001"
	first := doMinecraftTransferExport(t, server, codec, ownerKey, body, requestID, key)
	if first.Code != http.StatusCreated || host.metadataCalls != 1 || host.streamCalls != 1 || artifacts.prepare != 1 || artifacts.promote != 1 {
		t.Fatalf("first encrypted export: status=%d metadata=%d stream=%d prepare=%d promote=%d writes=%#v gate=%#v placement=%#v body=%s",
			first.Code, host.metadataCalls, host.streamCalls, artifacts.prepare, artifacts.promote, host.writes, host.state, placement, first.Body.String())
	}
	if strings.Contains(first.Body.String(), "path") || strings.Contains(first.Body.String(), "serverkit") || strings.Contains(first.Body.String(), "opaque encrypted bytes") {
		t.Fatalf("export response exposed local details: %s", first.Body.String())
	}
	var exported minecraftTransferExportResponse
	if err := json.Unmarshal(first.Body.Bytes(), &exported); err != nil || exported.TransferID != repository.transfer.ID ||
		exported.TransferID != exported.Manifest.ManifestID || repository.intent.TransferID != repository.intent.ManifestID ||
		exported.CiphertextSHA256 != artifacts.sha256 || exported.CiphertextBytes != uint64(len(artifacts.data)) ||
		minecraftremote.VerifyTransferManifest(exported.Manifest, exported.ManifestSignature, transferPublic, exported.Manifest) != nil {
		t.Fatalf("exported manifest or ciphertext metadata invalid: %#v err=%v", exported, err)
	}
	second := doMinecraftTransferExport(t, server, codec, ownerKey, body, "nonce-minecraft-transfer-export-retry-0001", key)
	if second.Code != http.StatusOK || !strings.Contains(second.Body.String(), `"replayed":true`) || host.metadataCalls != 1 ||
		host.streamCalls != 1 || artifacts.prepare != 1 || artifacts.verify != 4 {
		t.Fatalf("exact retry did not recover published transfer: status=%d metadata=%d stream=%d prepare=%d verify=%d body=%s",
			second.Code, host.metadataCalls, host.streamCalls, artifacts.prepare, artifacts.verify, second.Body.String())
	}
	runnerRequest := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodGet,
		"/api/v1/minecraft/runner/"+runner.ID+"/transfers/"+repository.transfer.ID+"/manifest", nil,
		"223344556677889900aabbccddeeff01")
	manifestResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(manifestResponse, runnerRequest)
	if manifestResponse.Code != http.StatusOK || manifestResponse.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(manifestResponse.Body.String(), `"ciphertextSHA256":"`+artifacts.sha256+`"`) ||
		!strings.Contains(manifestResponse.Body.String(), `"ciphertextBytes":`+strconv.FormatUint(repository.transfer.CiphertextBytes, 10)) {
		t.Fatalf("runner manifest response missing authenticated transfer metadata: %d %s", manifestResponse.Code, manifestResponse.Body.String())
	}
	var manifestReply minecraftTransferManifestResponse
	if err := json.Unmarshal(manifestResponse.Body.Bytes(), &manifestReply); err != nil || manifestReply.TransferID != repository.transfer.ID ||
		manifestReply.CiphertextBytes != repository.transfer.CiphertextBytes || manifestReply.ChunkCount != repository.transfer.ExpectedChunkCount ||
		minecraftremote.VerifyTransferManifest(manifestReply.Manifest, manifestReply.Signature, transferPublic, manifestReply.Manifest) != nil {
		t.Fatalf("runner manifest was not independently verifiable: %#v err=%v", manifestReply, err)
	}
	query := signedMinecraftRunnerRequest(t, runnerPrivate, http.MethodGet,
		"/api/v1/minecraft/runner/"+runner.ID+"/transfers/"+repository.transfer.ID+"/manifest?download=1", nil,
		"223344556677889900aabbccddeeff02")
	queryResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(queryResponse, query)
	if queryResponse.Code != http.StatusBadRequest {
		t.Fatalf("manifest query was accepted: %d %s", queryResponse.Code, queryResponse.Body.String())
	}
	repository.transfer.State = store.MinecraftTransferDownloaded
	artifacts.verifyErr = errors.New("downloaded source artifact must already be removed")
	downloadedRetry := doMinecraftTransferExport(t, server, codec, ownerKey, body,
		"nonce-minecraft-transfer-export-downloaded-0001", key)
	if downloadedRetry.Code != http.StatusOK || !strings.Contains(downloadedRetry.Body.String(), `"state":"downloaded"`) ||
		!strings.Contains(downloadedRetry.Body.String(), `"replayed":true`) || artifacts.verify != 4 {
		t.Fatalf("published owner retry failed after runner download: status=%d verifies=%d body=%s",
			downloadedRetry.Code, artifacts.verify, downloadedRetry.Body.String())
	}
}

func TestMinecraftPlacementBackupExportRejectsStalePlacementBeforeHearthside(t *testing.T) {
	server, database, ownerKey, codec := newTestServer(t, "owner")
	defer database.Close()
	placement := minecraftExportStagingTargetPlacement(t)
	runner, runnerPrivate, runnerAge := minecraftExportRunner(t, placement.TargetID)
	defer clear(runnerPrivate)
	defer runnerAge.Clear()
	transferPublic, transferPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(transferPrivate)
	server.minecraftTransferSigningPublicKey = transferPublic
	server.repo = &minecraftExportTestRepository{Repository: server.repo, placement: placement, runner: runner}
	host := &minecraftExportTestHost{apiMinecraftRemoteStopGateHost: &apiMinecraftRemoteStopGateHost{
		state: hostrpc.MinecraftPlacementGateProjection(placement), failRevision: map[uint64]int{},
		profileOutput: apiServerProfileOutput(t, placement.ProfileID, placement.ProfileID)}}
	server.host = host
	server.minecraftStatus = apiMinecraftStatusReader{status: apiMinecraftStatus("stopped")}
	server.minecraftTransferArtifacts = &minecraftExportTestArtifacts{}
	changed := placement
	changed.Revision++
	response := doMinecraftTransferExport(t, server, codec, ownerKey, minecraftTransferExportBody(changed),
		"nonce-minecraft-transfer-export-stale-000001", "minecraft-transfer-export-stale-key-0001")
	if response.Code != http.StatusConflict || host.metadataCalls != 0 || host.streamCalls != 0 {
		t.Fatalf("stale placement reached Hearthside: status=%d metadata=%d stream=%d body=%s",
			response.Code, host.metadataCalls, host.streamCalls, response.Body.String())
	}
}

func minecraftExportStagingTargetPlacement(t *testing.T) minecraftremote.Placement {
	t.Helper()
	placement, err := minecraftremote.NewLocalPlacement(strings.Repeat("a", 32), "paper-main", false)
	if err != nil {
		t.Fatal(err)
	}
	placement, err = minecraftremote.AdvancePlacement(placement, minecraftremote.ActionBeginOffload, minecraftremote.PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: "runner-export", JobID: strings.Repeat("b", 32),
		Epoch: placement.Epoch, OwnerConfirmed: true, Now: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	placement, err = minecraftremote.AdvancePlacement(placement, minecraftremote.ActionSourceStopped, minecraftremote.PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: placement.TargetID, JobID: placement.JobID,
		Epoch: placement.Epoch, SourceStopped: true, LocalStopped: true, Now: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	placement, err = minecraftremote.AdvancePlacement(placement, minecraftremote.ActionBackupVerified, minecraftremote.PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: placement.TargetID, JobID: placement.JobID,
		Epoch: placement.Epoch, LocalStopped: true, BackupVerified: true, BackupID: strings.Repeat("c", 32),
		BackupSHA256: strings.Repeat("d", 64), BackupBytes: 4096, Now: time.Now().UTC(),
	})
	if err != nil || minecraftremote.ValidatePlacement(placement) != nil || placement.Phase != minecraftremote.PhaseStagingTarget {
		t.Fatalf("test export placement invalid: %#v err=%v", placement, err)
	}
	return placement
}

func minecraftExportRunner(t *testing.T, runnerID string) (store.MinecraftRunner, ed25519.PrivateKey, minecraftremote.AgeKeyPair) {
	t.Helper()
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
	signature, err := minecraftremote.SignAgeRecipientBinding(binding, privateKey)
	if err != nil {
		agePair.Clear()
		t.Fatal(err)
	}
	return store.MinecraftRunner{ID: runnerID, OwnerSubject: "user-1", PublicKey: publicKey, SigningKeyID: minecraftremote.Ed25519KeyID(publicKey),
		AgeBinding: binding, AgeBindingSignature: signature, State: "active"}, privateKey, agePair
}

func minecraftTransferExportBody(placement minecraftremote.Placement) string {
	return `{"targetId":"` + placement.TargetID + `","jobId":"` + placement.JobID + `","expectedRevision":` +
		strconv.FormatUint(placement.Revision, 10) + `,"expectedEpoch":` + strconv.FormatUint(placement.Epoch, 10) +
		`,"confirmation":"EXPORT ` + placement.ProfileID + ` TO ` + placement.TargetID + `"}`
}

func doMinecraftTransferExport(t *testing.T, server *Server, codec *auth.SessionCodec, ownerKey ed25519.PrivateKey,
	body, requestID, key string) *httptest.ResponseRecorder {
	t.Helper()
	request := signedAPIRequest(t, codec, ownerKey, http.MethodPost,
		"/api/v1/modules/minecraft/server-profiles/paper-main/placement/export", []byte(body), true, requestID, key)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}
