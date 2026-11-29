package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftTransferCompleteTestRepository struct {
	Repository
	runnerID      string
	owner         string
	public        ed25519.PublicKey
	transfer      store.MinecraftTransfer
	removeErr     error
	completeCalls int
	request       store.MinecraftTransferDownloadCompleteRequest
}

func (r *minecraftTransferCompleteTestRepository) GetMinecraftRunnerForNodeRequest(_ context.Context, runnerID string) (store.MinecraftRunnerAuthentication, error) {
	if runnerID != r.runnerID {
		return store.MinecraftRunnerAuthentication{}, store.ErrMinecraftRunnerUnavailable
	}
	return store.MinecraftRunnerAuthentication{RunnerID: runnerID, OwnerSubject: r.owner, PublicKey: r.public,
		SigningKeyID: "test-signing-key", State: "active"}, nil
}

func (r *minecraftTransferCompleteTestRepository) CompleteMinecraftTransferDownload(_ context.Context,
	artifacts store.MinecraftTransferArtifactRemover, request store.MinecraftTransferDownloadCompleteRequest,
	_ time.Time) (store.MinecraftTransfer, bool, error) {
	r.completeCalls++
	r.request = request
	if request.Proof.RunnerID != r.transfer.RunnerID || request.ID != r.transfer.ID {
		return store.MinecraftTransfer{}, false, store.ErrMinecraftTransferNotFound
	}
	if request.CiphertextBytes != r.transfer.CiphertextBytes || request.CiphertextSHA256 != r.transfer.CiphertextSHA256 {
		return store.MinecraftTransfer{}, false, store.ErrMinecraftTransferConflict
	}
	if r.transfer.State == store.MinecraftTransferDownloaded {
		return r.transfer, true, nil
	}
	if err := artifacts.Remove(r.transfer.ID); err != nil {
		return store.MinecraftTransfer{}, false, store.ErrMinecraftTransferUnavailable
	}
	r.transfer.State = store.MinecraftTransferDownloaded
	now := time.Now().UTC()
	r.transfer.FinishedAt = &now
	return r.transfer, false, nil
}

type minecraftTransferCompleteTestArtifacts struct {
	removeCalls int
	err         error
}

func (a *minecraftTransferCompleteTestArtifacts) Remove(id string) error {
	a.removeCalls++
	if id == "" {
		return errors.New("empty transfer id")
	}
	return a.err
}

func (*minecraftTransferCompleteTestArtifacts) PutChunk(minecraftremote.TransferArtifactMetadata, []byte) (bool, error) {
	return false, errors.New("unexpected ciphertext chunk write in completion test")
}

func TestMinecraftTransferCompletionAuthenticatesAndRetriesWithoutSecondRemoval(t *testing.T) {
	server, database, _, _ := newTestServer(t, "owner")
	defer database.Close()
	runnerID, transferID := "runner-finish", strings.Repeat("a", 32)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	transfer := store.MinecraftTransfer{ID: transferID, OwnerSubject: "user-1", RunnerID: runnerID,
		ProfileID: "paper-main", CiphertextBytes: 19, CiphertextSHA256: strings.Repeat("b", 64), State: store.MinecraftTransferActive}
	repository := &minecraftTransferCompleteTestRepository{Repository: server.repo, runnerID: runnerID, owner: "user-1", public: publicKey, transfer: transfer}
	artifacts := &minecraftTransferCompleteTestArtifacts{}
	server.repo, server.minecraftTransferArtifacts = repository, artifacts
	body := `{"ciphertextBytes":19,"ciphertextSha256":"` + transfer.CiphertextSHA256 + `"}`
	first := doMinecraftTransferCompletion(t, server, privateKey, runnerID, transferID, body, "0123456789abcdef0123456789abcdef")
	if first.Code != http.StatusOK || artifacts.removeCalls != 1 || repository.completeCalls != 1 ||
		!strings.Contains(first.Body.String(), `"state":"downloaded"`) || !strings.Contains(first.Body.String(), `"replayed":false`) ||
		strings.Contains(first.Body.String(), "path") {
		t.Fatalf("first completion = %d removes=%d calls=%d body=%s", first.Code, artifacts.removeCalls, repository.completeCalls, first.Body.String())
	}
	if repository.request.Proof.RunnerID != runnerID || repository.request.Proof.RequestID != "0123456789abcdef0123456789abcdef" ||
		repository.request.Proof.SignedAt.IsZero() || repository.request.CiphertextBytes != transfer.CiphertextBytes ||
		repository.request.CiphertextSHA256 != transfer.CiphertextSHA256 {
		t.Fatalf("store did not receive the verified signed completion request: %#v", repository.request)
	}
	second := doMinecraftTransferCompletion(t, server, privateKey, runnerID, transferID, body, "1123456789abcdef0123456789abcdef")
	if second.Code != http.StatusOK || artifacts.removeCalls != 1 || repository.completeCalls != 2 || !strings.Contains(second.Body.String(), `"replayed":true`) {
		t.Fatalf("exact completion retry repeated removal or failed: status=%d removes=%d calls=%d body=%s",
			second.Code, artifacts.removeCalls, repository.completeCalls, second.Body.String())
	}
}

func TestMinecraftTransferCompletionRejectsWrongRunnerDigestAndRemovalFailure(t *testing.T) {
	for _, test := range []struct {
		name       string
		pathRunner string
		body       func(string) string
		removeErr  error
		wantStatus int
		wantRemove int
	}{
		{name: "wrong runner", pathRunner: "runner-other", wantStatus: http.StatusForbidden},
		{name: "wrong digest", wantStatus: http.StatusConflict, body: func(body string) string {
			return strings.Replace(body, strings.Repeat("b", 64), strings.Repeat("c", 64), 1)
		}},
		{name: "artifact removal failure", wantStatus: http.StatusServiceUnavailable, removeErr: errors.New("injected removal failure"), wantRemove: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, database, _, _ := newTestServer(t, "owner")
			defer database.Close()
			runnerID, transferID := "runner-finish", strings.Repeat("a", 32)
			publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(privateKey)
			transfer := store.MinecraftTransfer{ID: transferID, OwnerSubject: "user-1", RunnerID: runnerID,
				ProfileID: "paper-main", CiphertextBytes: 19, CiphertextSHA256: strings.Repeat("b", 64), State: store.MinecraftTransferActive}
			repository := &minecraftTransferCompleteTestRepository{Repository: server.repo, runnerID: runnerID, owner: "user-1", public: publicKey, transfer: transfer}
			artifacts := &minecraftTransferCompleteTestArtifacts{err: test.removeErr}
			server.repo, server.minecraftTransferArtifacts = repository, artifacts
			body := `{"ciphertextBytes":19,"ciphertextSha256":"` + transfer.CiphertextSHA256 + `"}`
			if test.body != nil {
				body = test.body(body)
			}
			pathRunner := test.pathRunner
			if pathRunner == "" {
				pathRunner = runnerID
			}
			response := doMinecraftTransferCompletion(t, server, privateKey, pathRunner, transferID, body, "2123456789abcdef0123456789abcdef")
			if response.Code != test.wantStatus || artifacts.removeCalls != test.wantRemove {
				t.Fatalf("completion failure status=%d removeCalls=%d wantStatus=%d wantRemove=%d body=%s",
					response.Code, artifacts.removeCalls, test.wantStatus, test.wantRemove, response.Body.String())
			}
		})
	}
}

func TestMinecraftTransferCompletionRequiresExactJSONRequestShape(t *testing.T) {
	server, database, _, _ := newTestServer(t, "owner")
	defer database.Close()
	request := httptest.NewRequest(http.MethodPost,
		"/api/v1/minecraft/runner/runner-finish/transfers/"+strings.Repeat("a", 32)+"/complete?x=1",
		strings.NewReader(`{"ciphertextBytes":19,"ciphertextSha256":"`+strings.Repeat("b", 64)+`"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "invalid_transfer_completion") {
		t.Fatalf("query string accepted by completion route: %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/minecraft/runner/runner-finish/transfers/"+strings.Repeat("a", 32)+"/complete", strings.NewReader(`{}`))
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("missing JSON media type accepted: %d %s", response.Code, response.Body.String())
	}
}

func doMinecraftTransferCompletion(t *testing.T, server *Server, privateKey ed25519.PrivateKey,
	runnerID, transferID, body, requestID string) *httptest.ResponseRecorder {
	t.Helper()
	request := signedMinecraftRunnerRequest(t, privateKey, http.MethodPost,
		"/api/v1/minecraft/runner/"+runnerID+"/transfers/"+transferID+"/complete", []byte(body), requestID)
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}
