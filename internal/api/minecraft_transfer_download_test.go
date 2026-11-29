package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftTransferDownloadArtifactStub struct {
	chunk    []byte
	calls    int
	metadata minecraftremote.TransferArtifactMetadata
	index    uint32
	err      error
}

func (s *minecraftTransferDownloadArtifactStub) PutChunk(minecraftremote.TransferArtifactMetadata, []byte) (bool, error) {
	return false, nil
}

func (s *minecraftTransferDownloadArtifactStub) ReadArtifactChunk(metadata minecraftremote.TransferArtifactMetadata, index uint32) ([]byte, error) {
	s.calls++
	s.metadata, s.index = metadata, index
	if s.err != nil {
		return nil, s.err
	}
	return append([]byte(nil), s.chunk...), nil
}

type minecraftTransferDownloadRepositoryStub struct {
	Repository
	transfer store.MinecraftTransfer
	chunk    []byte
	calls    int
	request  store.MinecraftTransferReadChunkRequest
	reader   store.MinecraftTransferArtifactReader
	err      error
}

func (r *minecraftTransferDownloadRepositoryStub) GetMinecraftRunnerForNodeRequest(ctx context.Context, runnerID string) (store.MinecraftRunnerAuthentication, error) {
	return r.Repository.(interface {
		GetMinecraftRunnerForNodeRequest(context.Context, string) (store.MinecraftRunnerAuthentication, error)
	}).GetMinecraftRunnerForNodeRequest(ctx, runnerID)
}

func (r *minecraftTransferDownloadRepositoryStub) ReadMinecraftTransferChunk(_ context.Context, reader store.MinecraftTransferArtifactReader,
	request store.MinecraftTransferReadChunkRequest, _ time.Time) (store.MinecraftTransfer, []byte, error) {
	r.calls++
	r.request, r.reader = request, reader
	if r.err != nil {
		return store.MinecraftTransfer{}, nil, r.err
	}
	metadata := minecraftremote.TransferArtifactMetadata{
		TransferID: r.transfer.ID, State: string(r.transfer.State), TotalBytes: r.transfer.CiphertextBytes,
		SHA256: r.transfer.CiphertextSHA256, ExpectedChunkCount: r.transfer.ExpectedChunkCount,
		ReceivedChunkCount: r.transfer.ReceivedChunkCount, ReceivedBytes: r.transfer.ReceivedBytes,
	}
	chunk, err := reader.ReadArtifactChunk(metadata, request.Index)
	return r.transfer, chunk, err
}

func TestMinecraftTransferChunkDownloadReturnsAuthenticatedBoundedFrame(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	const runnerID = "transfer-download-node"
	runner := enrollMinecraftRunnerForControlTest(t, server, ownerKey, codec, runnerID)
	transferID := strings.Repeat("a", 32)
	data := []byte("ciphertext-chunk")
	digest := sha256.Sum256(data)
	artifactStore := &minecraftTransferDownloadArtifactStub{chunk: data}
	server.minecraftTransferArtifacts = artifactStore
	transferRepository := &minecraftTransferDownloadRepositoryStub{Repository: repository, transfer: store.MinecraftTransfer{
		ID: transferID, RunnerID: runnerID, ProfileID: "paper-main", PlacementJobID: strings.Repeat("b", 32),
		WorkloadEpoch: 7, Direction: store.MinecraftTransferToRunner, State: store.MinecraftTransferActive,
		CiphertextBytes: uint64(len(data)), CiphertextSHA256: hex.EncodeToString(digest[:]), ExpectedChunkCount: 1,
	}}
	server.repo = transferRepository
	path := "/api/v1/minecraft/runner/" + runnerID + "/transfers/" + transferID + "/chunks/0"
	request := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodGet, path, nil, "ab112233445566778899aabbccddeeff")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" ||
		response.Header().Get("X-Content-Type-Options") != "nosniff" || response.Header().Get("Content-Type") != minecraftTransferChunkContentType ||
		response.Header().Get("Content-Length") != "124" || transferRepository.calls != 1 {
		t.Fatalf("transfer download status=%d headers=%#v calls=%d body=%x", response.Code, response.Header(), transferRepository.calls, response.Body.Bytes())
	}
	decoded, err := minecraftremote.DecodeTransferChunk(response.Body.Bytes(), transferID, uint64(len(data)), hex.EncodeToString(digest[:]),
		minecraftremote.MaxEncryptedTransferBytes)
	if err != nil || decoded.Index != 0 || decoded.Offset != 0 || !bytes.Equal(decoded.Data, data) {
		t.Fatalf("download frame=%#v err=%v", decoded, err)
	}
	if transferRepository.request.ID != transferID || transferRepository.request.Proof.RunnerID != runnerID ||
		transferRepository.request.Proof.RequestID != "ab112233445566778899aabbccddeeff" || transferRepository.request.Index != 0 ||
		transferRepository.reader != artifactStore || artifactStore.calls != 1 || artifactStore.metadata.TransferID != transferID || artifactStore.index != 0 {
		t.Fatalf("repository request=%#v calls=%d reader=%T metadata=%#v index=%d", transferRepository.request,
			transferRepository.calls, transferRepository.reader, artifactStore.metadata, artifactStore.index)
	}
}

func TestMinecraftTransferChunkDownloadAuthenticatesAndRejectsAmbiguousRequests(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	const runnerID = "transfer-download-auth-node"
	runner := enrollMinecraftRunnerForControlTest(t, server, ownerKey, codec, runnerID)
	server.minecraftTransferArtifacts = &minecraftTransferDownloadArtifactStub{chunk: []byte("cipher")}
	transferRepository := &minecraftTransferDownloadRepositoryStub{Repository: repository, transfer: store.MinecraftTransfer{
		ID: strings.Repeat("c", 32), RunnerID: runnerID, ProfileID: "paper-main", Direction: store.MinecraftTransferToRunner,
		State: store.MinecraftTransferActive, CiphertextBytes: 6, CiphertextSHA256: strings.Repeat("d", 64), ExpectedChunkCount: 1,
	}}
	server.repo = transferRepository
	path := "/api/v1/minecraft/runner/" + runnerID + "/transfers/" + transferRepository.transfer.ID + "/chunks/0"
	newRequest := func(requestID, target string) *http.Request {
		t.Helper()
		return signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodGet, target, nil, requestID)
	}
	cases := []struct {
		name       string
		request    func() *http.Request
		wantStatus int
	}{
		{name: "bad signature", request: func() *http.Request {
			req := newRequest("ac112233445566778899aabbccddeeff", path)
			req.Header.Set("X-HomeOS-Runner-Signature", strings.Repeat("A", 86))
			return req
		}, wantStatus: http.StatusForbidden},
		{name: "query string", request: func() *http.Request {
			return newRequest("ad112233445566778899aabbccddeeff", path+"?unexpected=1")
		}, wantStatus: http.StatusBadRequest},
		{name: "body", request: func() *http.Request {
			req := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodGet, path, []byte("body"), "ae112233445566778899aabbccddeeff")
			return req
		}, wantStatus: http.StatusBadRequest},
		{name: "content type without body", request: func() *http.Request {
			req := newRequest("af112233445566778899aabbccddeeff", path)
			req.Header.Set("Content-Type", minecraftTransferChunkContentType)
			return req
		}, wantStatus: http.StatusBadRequest},
		{name: "noncanonical index", request: func() *http.Request {
			return newRequest("b0112233445566778899aabbccddeeff", strings.TrimSuffix(path, "/0")+"/00")
		}, wantStatus: http.StatusBadRequest},
		{name: "duplicate request ID", request: func() *http.Request {
			req := newRequest("b1112233445566778899aabbccddeeff", path)
			req.Header.Add("X-HomeOS-Request-ID", "b2112233445566778899aabbccddeeff")
			return req
		}, wantStatus: http.StatusForbidden},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			before := transferRepository.calls
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, test.request())
			if response.Code != test.wantStatus || transferRepository.calls != before {
				t.Fatalf("status=%d calls=%d before=%d body=%s; want %d without repository call", response.Code,
					transferRepository.calls, before, response.Body.String(), test.wantStatus)
			}
		})
	}
}

func TestMinecraftTransferChunkDownloadMapsUnavailableAndReplayWithoutLeakingDetails(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	const runnerID = "transfer-download-errors"
	runner := enrollMinecraftRunnerForControlTest(t, server, ownerKey, codec, runnerID)
	artifactStore := &minecraftTransferDownloadArtifactStub{chunk: []byte("cipher")}
	server.minecraftTransferArtifacts = artifactStore
	transferRepository := &minecraftTransferDownloadRepositoryStub{Repository: repository, transfer: store.MinecraftTransfer{
		ID: strings.Repeat("e", 32), RunnerID: runnerID, ProfileID: "paper-main", Direction: store.MinecraftTransferToRunner,
		State: store.MinecraftTransferActive, CiphertextBytes: 6, CiphertextSHA256: strings.Repeat("d", 64), ExpectedChunkCount: 1,
	}}
	server.repo = transferRepository
	path := "/api/v1/minecraft/runner/" + runnerID + "/transfers/" + transferRepository.transfer.ID + "/chunks/0"
	for _, test := range []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{name: "unknown transfer", err: store.ErrMinecraftTransferNotFound, wantStatus: http.StatusNotFound, wantCode: "transfer_not_found"},
		{name: "placement conflict", err: store.ErrMinecraftTransferConflict, wantStatus: http.StatusConflict, wantCode: "transfer_conflict"},
		{name: "replayed envelope", err: store.ErrMinecraftRunnerNonceReplay, wantStatus: http.StatusForbidden, wantCode: "runner_request_rejected"},
		{name: "storage unavailable", err: errors.New("private /var/lib/homeos/minecraft path leaked"), wantStatus: http.StatusServiceUnavailable, wantCode: "transfer_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			transferRepository.err = test.err
			request := signedMinecraftRunnerRequest(t, runner.privateKey, http.MethodGet, path, nil,
				strings.Repeat("c", 1)+strings.Repeat("1", 31))
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != test.wantStatus || !strings.Contains(response.Body.String(), `"error":"`+test.wantCode+`"`) ||
				strings.Contains(response.Body.String(), "/var/lib/homeos/minecraft") {
				t.Fatalf("error response=%d %s", response.Code, response.Body.String())
			}
		})
	}
}
