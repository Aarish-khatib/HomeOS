package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

const maxMinecraftTransferCompleteBodyBytes = 1024

type minecraftTransferDownloadCompleteRepository interface {
	CompleteMinecraftTransferDownload(context.Context, store.MinecraftTransferArtifactRemover,
		store.MinecraftTransferDownloadCompleteRequest, time.Time) (store.MinecraftTransfer, bool, error)
}

type minecraftTransferDownloadCompleteInput struct {
	CiphertextBytes  uint64 `json:"ciphertextBytes"`
	CiphertextSHA256 string `json:"ciphertextSha256"`
}

type minecraftTransferDownloadCompleteResponse struct {
	TransferID string                       `json:"transferId"`
	State      store.MinecraftTransferState `json:"state"`
	Replayed   bool                         `json:"replayed"`
}

// completeMinecraftTransferDownload records the paired runner's signed
// assertion that it assembled and verified the exact complete ciphertext.
// The store rechecks current placement and durably removes the source artifact
// before marking the transfer terminal and releasing its reservation.
func (s *Server) completeMinecraftTransferDownload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	runnerID, transferID := r.PathValue("runnerID"), r.PathValue("transferID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" || !minecraftRemoteJobIDAPIValid(transferID) {
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft transfer was not found")
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_transfer_completion", "Minecraft transfer completion does not accept query parameters")
		return
	}
	if !minecraftTransferCompletionHasJSONContentType(r) || len(r.Header.Values("Content-Encoding")) != 0 {
		writeError(w, http.StatusUnsupportedMediaType, "invalid_transfer_completion", "Minecraft transfer completion requires an unencoded JSON body")
		return
	}
	body, tooLarge, input, err := readMinecraftTransferCompletionBody(w, r)
	if err != nil {
		if tooLarge {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_transfer_completion", "Minecraft transfer completion body is too large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_transfer_completion", "Minecraft transfer completion body is invalid")
		}
		return
	}
	defer clear(body)
	if input.CiphertextBytes == 0 || input.CiphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) ||
		!validMinecraftPlacementBackupDigest(input.CiphertextSHA256) {
		writeError(w, http.StatusBadRequest, "invalid_transfer_completion", "Minecraft transfer completion metadata is invalid")
		return
	}
	repository, ok := s.repo.(minecraftTransferDownloadCompleteRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer completion is unavailable")
		return
	}
	artifacts, ok := s.minecraftTransferArtifacts.(store.MinecraftTransferArtifactRemover)
	if !ok || artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer storage is unavailable")
		return
	}
	request, authentication, ok := s.authenticateMinecraftRunnerControlRequest(w, r, body)
	if !ok {
		return
	}
	transfer, replayed, err := repository.CompleteMinecraftTransferDownload(r.Context(), artifacts,
		store.MinecraftTransferDownloadCompleteRequest{
			Proof: minecraftRunnerNodeProof(authentication.RunnerID, request), ID: transferID,
			CiphertextBytes: input.CiphertextBytes, CiphertextSHA256: input.CiphertextSHA256,
		}, time.Now().UTC())
	if err != nil {
		s.writeMinecraftTransferDownloadCompleteError(w, err)
		return
	}
	if transfer.ID != transferID || transfer.RunnerID != runnerID || transfer.CiphertextBytes != input.CiphertextBytes ||
		transfer.CiphertextSHA256 != input.CiphertextSHA256 || transfer.State != store.MinecraftTransferDownloaded {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer completion could not be verified")
		return
	}
	writeJSON(w, http.StatusOK, minecraftTransferDownloadCompleteResponse{TransferID: transfer.ID, State: transfer.State, Replayed: replayed})
}

func minecraftTransferCompletionHasJSONContentType(r *http.Request) bool {
	values := r.Header.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	mediaType, parameters, err := mime.ParseMediaType(values[0])
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	for name, value := range parameters {
		if !strings.EqualFold(name, "charset") || !strings.EqualFold(value, "utf-8") {
			return false
		}
	}
	return true
}

func readMinecraftTransferCompletionBody(w http.ResponseWriter, r *http.Request) ([]byte, bool, minecraftTransferDownloadCompleteInput, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMinecraftTransferCompleteBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxError *http.MaxBytesError
		return nil, errors.As(err, &maxError), minecraftTransferDownloadCompleteInput{}, err
	}
	if len(body) == 0 || manifest.ValidateJSON(body) != nil {
		clear(body)
		return nil, false, minecraftTransferDownloadCompleteInput{}, errors.New("Minecraft transfer completion JSON is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var input minecraftTransferDownloadCompleteInput
	if err := decoder.Decode(&input); err != nil {
		clear(body)
		return nil, false, minecraftTransferDownloadCompleteInput{}, err
	}
	var trailing any
	if !errors.Is(decoder.Decode(&trailing), io.EOF) {
		clear(body)
		return nil, false, minecraftTransferDownloadCompleteInput{}, errors.New("Minecraft transfer completion JSON has trailing data")
	}
	return body, false, input, nil
}

func (s *Server) writeMinecraftTransferDownloadCompleteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrMinecraftTransferNotFound):
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft transfer was not found")
	case errors.Is(err, store.ErrMinecraftTransferConflict):
		writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft transfer completion conflicts with its active ciphertext")
	case errors.Is(err, store.ErrMinecraftRunnerNonceReplay):
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
	default:
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer completion is unavailable")
	}
}
