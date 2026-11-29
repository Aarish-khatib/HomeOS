package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftTransferChunkArtifactStub struct{}

func (minecraftTransferChunkArtifactStub) PutChunk(minecraftremote.TransferArtifactMetadata, []byte) (bool, error) {
	return false, nil
}

type minecraftTransferChunkRepositoryStub struct {
	Repository
	transfer store.MinecraftTransfer
	request  store.MinecraftTransferChunkRequest
	writer   store.MinecraftTransferArtifactWriter
}

func (r *minecraftTransferChunkRepositoryStub) PersistMinecraftTransferChunk(_ context.Context,
	writer store.MinecraftTransferArtifactWriter, request store.MinecraftTransferChunkRequest, _ time.Time,
) (store.MinecraftTransfer, bool, error) {
	request.Frame = append([]byte(nil), request.Frame...)
	r.request = request
	r.writer = writer
	return r.transfer, false, nil
}

func (r *minecraftTransferChunkRepositoryStub) GetMinecraftRunnerForNodeRequest(ctx context.Context, runnerID string) (store.MinecraftRunnerAuthentication, error) {
	return r.Repository.(interface {
		GetMinecraftRunnerForNodeRequest(context.Context, string) (store.MinecraftRunnerAuthentication, error)
	}).GetMinecraftRunnerForNodeRequest(ctx, runnerID)
}

func TestMinecraftTransferChunkIngressReturnsBoundedReceiptSummary(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	const runnerID = "transfer-response-node"
	runner := enrollMinecraftRunnerForControlTest(t, server, ownerKey, codec, runnerID)
	transferID := strings.Repeat("c", 32)
	data := []byte("ciphertext")
	digest := sha256.Sum256(data)
	frame, err := minecraftremote.EncodeTransferChunk(minecraftremote.TransferChunkFrame{
		TransferID: transferID, TotalBytes: uint64(len(data)), TotalSHA256: hex.EncodeToString(digest[:]),
		ChunkSHA256: hex.EncodeToString(digest[:]), Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	artifactStore := minecraftTransferChunkArtifactStub{}
	server.minecraftTransferArtifacts = artifactStore
	transferRepository := &minecraftTransferChunkRepositoryStub{
		Repository: repository,
		transfer: store.MinecraftTransfer{ID: transferID, RunnerID: runnerID, State: store.MinecraftTransferReceiptsComplete,
			ReceivedChunkCount: 1, ReceivedBytes: uint64(len(data))},
	}
	server.repo = transferRepository
	path := "/api/v1/minecraft/runner/" + runnerID + "/transfers/" + transferID + "/chunks"
	request := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPut, path, frame, "ac112233445566778899aabbccddeeff")
	request.Header.Set("Content-Type", minecraftTransferChunkContentType)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(response.Body.String(), `"state":"receipts-complete"`) ||
		!strings.Contains(response.Body.String(), `"receivedBytes":10`) ||
		!strings.Contains(response.Body.String(), `"replayed":false`) {
		t.Fatalf("transfer chunk response = %d %s headers=%#v", response.Code, response.Body.String(), response.Header())
	}
	if transferRepository.request.ID != transferID || transferRepository.request.Proof.RunnerID != runnerID ||
		transferRepository.request.Proof.RequestID != "ac112233445566778899aabbccddeeff" ||
		!bytes.Equal(transferRepository.request.Frame, frame) || transferRepository.writer != artifactStore {
		t.Fatalf("repository received incorrect transfer request: %#v writer=%T", transferRepository.request, transferRepository.writer)
	}
}

func TestMinecraftTransferChunkIngressAuthenticatesAndBoundsRequests(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	const runnerID = "transfer-node-01"
	runner := enrollMinecraftRunnerForControlTest(t, server, ownerKey, codec, runnerID)
	server.minecraftTransferArtifacts = minecraftTransferChunkArtifactStub{}

	data := []byte("encrypted-world-chunk")
	chunkDigest := sha256.Sum256(data)
	transferID := strings.Repeat("a", 32)
	frame, err := minecraftremote.EncodeTransferChunk(minecraftremote.TransferChunkFrame{
		TransferID: transferID, Index: 0, Offset: 0, TotalBytes: uint64(len(data)),
		TotalSHA256: hex.EncodeToString(chunkDigest[:]), ChunkSHA256: hex.EncodeToString(chunkDigest[:]), Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/minecraft/runner/" + runnerID + "/transfers/" + transferID + "/chunks"
	newRequest := func(requestID, target string) *http.Request {
		t.Helper()
		request := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPut, target, frame, requestID)
		request.Header.Set("Content-Type", minecraftTransferChunkContentType)
		return request
	}

	valid := newRequest("a0112233445566778899aabbccddeeff", path)
	validResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(validResponse, valid)
	if validResponse.Code != http.StatusNotFound || validResponse.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("signed request for unknown transfer = %d %s", validResponse.Code, validResponse.Body.String())
	}

	badSignature := newRequest("a1112233445566778899aabbccddeeff", path)
	badSignature.Header.Set("X-HomeOS-Runner-Signature", strings.Repeat("A", 86))
	badSignatureResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(badSignatureResponse, badSignature)
	if badSignatureResponse.Code != http.StatusForbidden {
		t.Fatalf("bad runner signature = %d %s", badSignatureResponse.Code, badSignatureResponse.Body.String())
	}

	query := newRequest("a2112233445566778899aabbccddeeff", path+"?unexpected=1")
	queryResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(queryResponse, query)
	if queryResponse.Code != http.StatusBadRequest {
		t.Fatalf("query-bearing transfer request = %d %s", queryResponse.Code, queryResponse.Body.String())
	}

	wrongMediaType := newRequest("a3112233445566778899aabbccddeeff", path)
	wrongMediaType.Header.Set("Content-Type", "application/json")
	wrongMediaTypeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongMediaTypeResponse, wrongMediaType)
	if wrongMediaTypeResponse.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong transfer media type = %d %s", wrongMediaTypeResponse.Code, wrongMediaTypeResponse.Body.String())
	}

	tooLarge := newRequest("a4112233445566778899aabbccddeeff", path)
	tooLarge.ContentLength = int64(minecraftremote.MaxTransferChunkFrameBytes) + 1
	tooLargeResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(tooLargeResponse, tooLarge)
	if tooLargeResponse.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized transfer request = %d %s", tooLargeResponse.Code, tooLargeResponse.Body.String())
	}

	unknownLength := newRequest("a6112233445566778899aabbccddeeff", path)
	unknownLength.ContentLength = -1
	unknownLengthResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(unknownLengthResponse, unknownLength)
	if unknownLengthResponse.Code != http.StatusNotFound {
		t.Fatalf("bounded unknown-length transfer request = %d %s", unknownLengthResponse.Code, unknownLengthResponse.Body.String())
	}

	empty := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPut, path, nil, "a7112233445566778899aabbccddeeff")
	empty.Header.Set("Content-Type", minecraftTransferChunkContentType)
	emptyResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(emptyResponse, empty)
	if emptyResponse.Code != http.StatusBadRequest {
		t.Fatalf("empty transfer request = %d %s", emptyResponse.Code, emptyResponse.Body.String())
	}

	busy := newRequest("a8112233445566778899aabbccddeeff", path)
	server.minecraftTransferChunkSlots <- struct{}{}
	server.minecraftTransferChunkSlots <- struct{}{}
	busyResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(busyResponse, busy)
	<-server.minecraftTransferChunkSlots
	<-server.minecraftTransferChunkSlots
	if busyResponse.Code != http.StatusTooManyRequests {
		t.Fatalf("saturated transfer ingress = %d %s", busyResponse.Code, busyResponse.Body.String())
	}
}

func TestMinecraftTransferChunkIngressRequiresArtifactStorage(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	const runnerID = "transfer-node-storage-01"
	runner := enrollMinecraftRunnerForControlTest(t, server, ownerKey, codec, runnerID)
	server.minecraftTransferArtifacts = nil
	path := "/api/v1/minecraft/runner/" + runnerID + "/transfers/" + strings.Repeat("b", 32) + "/chunks"
	request := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodPut, path, []byte("frame"),
		"a5112233445566778899aabbccddeeff")
	request.Header.Set("Content-Type", minecraftTransferChunkContentType)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing transfer storage = %d %s", response.Code, response.Body.String())
	}
}
