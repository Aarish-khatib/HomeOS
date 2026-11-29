package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftTransferDownloadRepository interface {
	ReadMinecraftTransferChunk(context.Context, store.MinecraftTransferArtifactReader, store.MinecraftTransferReadChunkRequest,
		time.Time) (store.MinecraftTransfer, []byte, error)
}

func (s *Server) sendMinecraftTransferChunk(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	runnerID, transferID := r.PathValue("runnerID"), r.PathValue("transferID")
	indexText := r.PathValue("index")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" || !minecraftRemoteJobIDAPIValid(transferID) {
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft transfer was not found")
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_transfer_chunk", "Minecraft transfer chunk request is invalid")
		return
	}
	index, err := strconv.ParseUint(indexText, 10, 32)
	if err != nil || strconv.FormatUint(index, 10) != indexText {
		writeError(w, http.StatusBadRequest, "invalid_transfer_chunk", "Minecraft transfer chunk request is invalid")
		return
	}
	if !minecraftTransferDownloadHasNoBody(r) {
		writeError(w, http.StatusBadRequest, "invalid_transfer_chunk", "Minecraft transfer chunk request is invalid")
		return
	}
	if s.minecraftTransferArtifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer storage is unavailable")
		return
	}
	reader, ok := s.minecraftTransferArtifacts.(store.MinecraftTransferArtifactReader)
	if !ok || reader == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer storage is unavailable")
		return
	}
	repository, ok := s.repo.(minecraftTransferDownloadRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer service is unavailable")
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
	request, authentication, ok := s.authenticateMinecraftRunnerControlRequest(w, r, nil)
	if !ok {
		return
	}
	transfer, chunk, err := repository.ReadMinecraftTransferChunk(r.Context(), reader,
		store.MinecraftTransferReadChunkRequest{
			Proof: minecraftRunnerNodeProof(authentication.RunnerID, request), ID: transferID, Index: uint32(index),
		}, time.Now().UTC())
	if err != nil {
		s.writeMinecraftTransferDownloadError(w, err)
		return
	}
	defer clear(chunk)
	if transfer.ID != transferID || transfer.RunnerID != runnerID || transfer.Direction != store.MinecraftTransferToRunner ||
		transfer.State != store.MinecraftTransferActive {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer storage is unavailable")
		return
	}
	frame, err := minecraftremote.EncodeTransferChunk(minecraftremote.TransferChunkFrame{
		TransferID: transfer.ID, Index: uint32(index), Offset: uint64(index) * minecraftremote.TransferChunkSize,
		TotalBytes: transfer.CiphertextBytes, TotalSHA256: transfer.CiphertextSHA256,
		ChunkSHA256: transferChunkSHA256(chunk), Data: chunk,
	})
	if err != nil || len(frame) > minecraftremote.MaxTransferChunkFrameBytes {
		clear(frame)
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer storage is unavailable")
		return
	}
	defer clear(frame)
	w.Header().Set("Content-Type", minecraftTransferChunkContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(frame)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(frame)
}

func minecraftTransferDownloadHasNoBody(r *http.Request) bool {
	return r.ContentLength == 0 && len(r.TransferEncoding) == 0 && len(r.Header.Values("Content-Type")) == 0 &&
		len(r.Header.Values("Content-Encoding")) == 0
}

func (s *Server) writeMinecraftTransferDownloadError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrMinecraftTransferNotFound):
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft transfer was not found")
	case errors.Is(err, store.ErrMinecraftTransferConflict):
		writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft transfer chunk is unavailable")
	case errors.Is(err, store.ErrMinecraftRunnerNonceReplay):
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
	default:
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer storage is unavailable")
	}
}

func transferChunkSHA256(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
