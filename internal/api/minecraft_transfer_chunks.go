package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

const minecraftTransferChunkContentType = "application/vnd.homeos.minecraft-transfer-chunk"

type minecraftTransferChunkRepository interface {
	PersistMinecraftTransferChunk(context.Context, store.MinecraftTransferArtifactWriter, store.MinecraftTransferChunkRequest, time.Time) (store.MinecraftTransfer, bool, error)
}

type minecraftTransferChunkResponse struct {
	TransferID         string                       `json:"transferId"`
	State              store.MinecraftTransferState `json:"state"`
	ReceivedChunkCount uint64                       `json:"receivedChunkCount"`
	ReceivedBytes      uint64                       `json:"receivedBytes"`
	Replayed           bool                         `json:"replayed"`
}

func (s *Server) receiveMinecraftTransferChunk(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	runnerID, transferID := r.PathValue("runnerID"), r.PathValue("transferID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" || !minecraftRemoteJobIDAPIValid(transferID) {
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft transfer was not found")
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_transfer_chunk", "Minecraft transfer chunk request is invalid")
		return
	}
	if s.minecraftTransferArtifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer storage is unavailable")
		return
	}
	repository, ok := s.repo.(minecraftTransferChunkRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer service is unavailable")
		return
	}
	contentTypes := r.Header.Values("Content-Type")
	contentEncodings := r.Header.Values("Content-Encoding")
	if len(contentTypes) != 1 || contentTypes[0] != minecraftTransferChunkContentType || len(contentEncodings) > 1 ||
		len(contentEncodings) == 1 && contentEncodings[0] != "" {
		writeError(w, http.StatusUnsupportedMediaType, "invalid_transfer_chunk", "Minecraft transfer chunk request is invalid")
		return
	}
	if r.ContentLength == 0 || r.ContentLength > int64(minecraftremote.MaxTransferChunkFrameBytes) {
		status := http.StatusBadRequest
		if r.ContentLength > int64(minecraftremote.MaxTransferChunkFrameBytes) {
			status = http.StatusRequestEntityTooLarge
		}
		writeError(w, status, "invalid_transfer_chunk", "Minecraft transfer chunk request is invalid")
		return
	}
	if s.minecraftTransferChunkSlots == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer service is unavailable")
		return
	}
	select {
	case s.minecraftTransferChunkSlots <- struct{}{}:
		defer func() { <-s.minecraftTransferChunkSlots }()
	default:
		writeError(w, http.StatusTooManyRequests, "transfer_busy", "Minecraft transfer service is busy")
		return
	}
	body, tooLarge, err := readMinecraftTransferChunkBody(w, r)
	if err != nil {
		if tooLarge {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_transfer_chunk", "Minecraft transfer chunk request is invalid")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_transfer_chunk", "Minecraft transfer chunk request is invalid")
		}
		return
	}
	defer clear(body)
	request, authentication, ok := s.authenticateMinecraftRunnerControlRequest(w, r, body)
	if !ok {
		return
	}
	transfer, replayed, err := repository.PersistMinecraftTransferChunk(r.Context(), s.minecraftTransferArtifacts,
		store.MinecraftTransferChunkRequest{Proof: minecraftRunnerNodeProof(authentication.RunnerID, request), ID: transferID, Frame: body}, time.Now().UTC())
	if err != nil {
		s.writeMinecraftTransferChunkError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, minecraftTransferChunkResponse{TransferID: transfer.ID, State: transfer.State,
		ReceivedChunkCount: transfer.ReceivedChunkCount, ReceivedBytes: transfer.ReceivedBytes, Replayed: replayed})
}

func readMinecraftTransferChunkBody(w http.ResponseWriter, r *http.Request) ([]byte, bool, error) {
	r.Body = http.MaxBytesReader(w, r.Body, int64(minecraftremote.MaxTransferChunkFrameBytes))
	body, err := io.ReadAll(r.Body)
	if err == nil && len(body) > 0 && len(body) <= minecraftremote.MaxTransferChunkFrameBytes {
		return body, false, nil
	}
	var maxBytesError *http.MaxBytesError
	if errors.As(err, &maxBytesError) {
		clear(body)
		return nil, true, err
	}
	clear(body)
	if err != nil {
		return nil, false, err
	}
	return nil, false, errors.New("Minecraft transfer frame is empty or invalid")
}

func (s *Server) writeMinecraftTransferChunkError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrMinecraftTransferNotFound):
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft transfer was not found")
	case errors.Is(err, store.ErrMinecraftTransferConflict):
		writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft transfer chunk conflicts with current state")
	case errors.Is(err, store.ErrMinecraftTransferCapacityExceeded):
		writeError(w, http.StatusInsufficientStorage, "transfer_capacity_exceeded", "Minecraft transfer capacity is unavailable")
	default:
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer service is unavailable")
	}
}
