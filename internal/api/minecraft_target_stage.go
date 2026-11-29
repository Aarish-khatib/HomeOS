package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type minecraftTargetStageRepository interface {
	GetMinecraftTargetAttestationKey(context.Context, string, string) (store.MinecraftTargetAttestationKey, error)
	CommitMinecraftTargetStage(context.Context, store.MinecraftTargetStageCommitRequest, time.Time) (store.MinecraftPlacementJob, bool, error)
}

type minecraftTargetStageResponse struct {
	TransferID  string                      `json:"transferId"`
	CandidateID string                      `json:"candidateId"`
	Placement   minecraftremote.Placement   `json:"placement"`
	Job         store.MinecraftPlacementJob `json:"job"`
	Replayed    bool                        `json:"replayed"`
}

// completeMinecraftTargetStage accepts only a runner-authenticated envelope
// whose Hearthside signature matches the owner's pin. The store repeats the
// signature check against the transactional pin and binds the exact downloaded
// transfer, placement CAS, nonce, idempotency record, and audit entries.
func (s *Server) completeMinecraftTargetStage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	runnerID, transferID := r.PathValue("runnerID"), r.PathValue("transferID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" || !minecraftRemoteJobIDAPIValid(transferID) {
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft target-stage transfer was not found")
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_target_stage_receipt", "Minecraft target-stage receipt does not accept query parameters")
		return
	}
	if !minecraftTransferCompletionHasJSONContentType(r) || len(r.Header.Values("Content-Encoding")) != 0 {
		writeError(w, http.StatusUnsupportedMediaType, "invalid_target_stage_receipt", "Minecraft target-stage receipt requires an unencoded JSON body")
		return
	}
	var untrusted minecraftremote.MinecraftTargetStageReceiptEnvelope
	body, err := readMinecraftRunnerJSON(w, r, &untrusted)
	if err != nil || len(body) > 8192 {
		clear(body)
		writeError(w, http.StatusBadRequest, "invalid_target_stage_receipt", "Minecraft target-stage receipt envelope is invalid")
		return
	}
	defer clear(body)
	envelope, err := minecraftremote.ParseMinecraftTargetStageReceiptEnvelope(body)
	if err != nil || envelope.Receipt.TransferID != transferID || envelope.Receipt.TargetID != runnerID {
		writeError(w, http.StatusBadRequest, "invalid_target_stage_receipt", "Minecraft target-stage receipt does not match its route")
		return
	}
	request, authentication, ok := s.authenticateMinecraftRunnerControlRequest(w, r, body)
	if !ok {
		return
	}
	if authentication.RunnerID != runnerID || authentication.OwnerSubject == "" {
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
		return
	}
	repository, ok := s.repo.(minecraftTargetStageRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "target_stage_unavailable", "Minecraft target-stage completion is unavailable")
		return
	}
	pinned, err := repository.GetMinecraftTargetAttestationKey(r.Context(), authentication.OwnerSubject, runnerID)
	if err != nil || pinned.RunnerID != runnerID || len(pinned.PublicKey) != 32 ||
		minecraftremote.VerifyMinecraftTargetStageReceipt(envelope, pinned.PublicKey) != nil {
		writeError(w, http.StatusForbidden, "target_receipt_rejected", "Hearthside target receipt could not be verified against the owner pin")
		return
	}
	job, replayed, err := repository.CommitMinecraftTargetStage(r.Context(), store.MinecraftTargetStageCommitRequest{
		OwnerSubject: authentication.OwnerSubject,
		RunnerID:     runnerID, TransferID: transferID, RequestID: request.RequestID,
		Proof: store.MinecraftPlacementNodeProof{
			RunnerID: runnerID, RequestID: request.RequestID, SignedAt: time.Unix(request.Timestamp, 0).UTC(),
		},
		Receipt: envelope,
	}, time.Now().UTC())
	if err != nil {
		s.writeMinecraftTargetStageError(w, err)
		return
	}
	if job.Action != string(minecraftremote.ActionTargetStaged) || job.ResultPlacement.Phase != minecraftremote.PhaseTargetStaged ||
		job.PlacementJobID != envelope.Receipt.PlacementJobID || job.ResultPlacement.TargetID != runnerID ||
		job.ResultPlacement.TargetProfileID != envelope.Receipt.TargetProfileID {
		writeError(w, http.StatusServiceUnavailable, "target_stage_unavailable", "Minecraft target-stage transition could not be confirmed")
		return
	}
	writeJSON(w, http.StatusOK, minecraftTargetStageResponse{
		TransferID: transferID, CandidateID: envelope.Receipt.CandidateID, Placement: job.ResultPlacement, Job: job, Replayed: replayed,
	})
}

func (s *Server) writeMinecraftTargetStageError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrMinecraftTargetAttestationUnavailable):
		writeError(w, http.StatusForbidden, "target_receipt_rejected", "Hearthside target receipt could not be verified against the owner pin")
	case errors.Is(err, store.ErrMinecraftTargetAttestationConflict), errors.Is(err, store.ErrMinecraftTransferConflict),
		errors.Is(err, store.ErrMinecraftPlacementConflict):
		writeError(w, http.StatusConflict, "target_stage_conflict", "Minecraft target-stage receipt conflicts with the current transfer or placement")
	case errors.Is(err, store.ErrMinecraftRunnerNonceReplay):
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
	case errors.Is(err, store.ErrMinecraftPlacementNotFound), errors.Is(err, store.ErrMinecraftTransferNotFound):
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft target-stage transfer was not found")
	default:
		writeError(w, http.StatusServiceUnavailable, "target_stage_unavailable", "Minecraft target-stage completion is unavailable")
	}
}
