package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"time"

	"homeos/internal/auth"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

const minecraftTransferExportTimeout = 2 * time.Hour

type minecraftTransferExportRepository interface {
	LookupMinecraftTransferExportIntent(context.Context, string, string, string, string, string) (store.MinecraftTransferExportIntent, error)
	CreateOrReplayMinecraftTransferExportIntent(context.Context, store.MinecraftTransferExportIntentRequest, time.Time) (store.MinecraftTransferExportIntent, bool, error)
	MarkMinecraftTransferExportCiphertextPrepared(context.Context, store.MinecraftTransferExportIntentPreparedRequest, time.Time) (store.MinecraftTransferExportIntent, bool, error)
	CreateMinecraftTransfer(context.Context, store.MinecraftTransferCreateRequest, time.Time) (store.MinecraftTransfer, bool, error)
	GetMinecraftPlacement(context.Context, string, string) (minecraftremote.Placement, error)
	GetMinecraftRunner(context.Context, string, string) (store.MinecraftRunner, error)
	GetMinecraftTransfer(context.Context, string, string, string) (store.MinecraftTransfer, error)
	ReadMinecraftTransferExportManifest(context.Context, store.MinecraftTransferManifestReadRequest, time.Time) (json.RawMessage, string, error)
}

type minecraftTransferExportHostCaller interface {
	CallMinecraftPlacementBackupMetadata(context.Context, hostrpc.MinecraftPlacementBackupOpen, string) (hostrpc.MinecraftPlacementBackupResult, error)
	CallMinecraftTransferManifestSignature(context.Context, minecraftremote.TransferManifest, ed25519.PublicKey, string) (string, error)
	StreamMinecraftPlacementBackup(context.Context, minecraftremote.TransferManifest, string, minecraftremote.AgeRecipientBinding, string,
		ed25519.PublicKey, ed25519.PublicKey, string) (hostrpc.MinecraftPlacementBackupResult, io.ReadCloser, error)
}

type minecraftEncryptedArtifactStore interface {
	PrepareEncryptedArtifact(string, io.Reader) (uint64, string, error)
	VerifyPreparedArtifact(minecraftremote.TransferArtifactMetadata) error
	PromotePreparedArtifact(minecraftremote.TransferArtifactMetadata) (bool, error)
}

type minecraftTransferExportInput struct {
	TargetID         string `json:"targetId"`
	JobID            string `json:"jobId"`
	ExpectedRevision uint64 `json:"expectedRevision"`
	ExpectedEpoch    uint64 `json:"expectedEpoch"`
	Confirmation     string `json:"confirmation"`
}

type minecraftTransferExportResponse struct {
	TransferID         string                           `json:"transferId"`
	ProfileID          string                           `json:"profileId"`
	RunnerID           string                           `json:"runnerId"`
	State              store.MinecraftTransferState     `json:"state"`
	Manifest           minecraftremote.TransferManifest `json:"manifest"`
	ManifestSignature  string                           `json:"manifestSignature"`
	CiphertextSHA256   string                           `json:"ciphertextSha256"`
	CiphertextBytes    uint64                           `json:"ciphertextBytes"`
	ExpectedChunkCount uint64                           `json:"expectedChunkCount"`
	Replayed           bool                             `json:"replayed"`
}

type minecraftTransferManifestResponse struct {
	Manifest         minecraftremote.TransferManifest `json:"manifest"`
	Signature        string                           `json:"signature"`
	TransferID       string                           `json:"transferId"`
	CiphertextBytes  uint64                           `json:"ciphertextBytes"`
	CiphertextSHA256 string                           `json:"ciphertextSHA256"`
	ChunkCount       uint64                           `json:"chunkCount"`
}

// exportMinecraftPlacementBackup encrypts only the exact verified, stopped
// Hearthside placement backup to the paired runner's stored age recipient.
// The durable intent and artifact store make retries resume the same bytes.
func (s *Server) exportMinecraftPlacementBackup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	session, device, ok := s.authorizeMinecraftRunnerOwner(w, r, true)
	if !ok {
		return
	}
	profileID := r.PathValue("profileID")
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		s.failMinecraftTransferExportRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "invalid_transfer_export", "Minecraft export requests do not accept query parameters")
		return
	}
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		s.failMinecraftTransferExportRequest(r.Context(), r, session, device, "invalid-profile-id")
		writeError(w, http.StatusNotFound, "minecraft_profile_not_found", "Minecraft server profile was not found")
		return
	}
	externalKey, validKey := idempotencyKey(r)
	if !validKey {
		s.failMinecraftTransferExportRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	var input minecraftTransferExportInput
	body, decodeErr := readMinecraftRunnerJSON(w, r, &input)
	defer clear(body)
	if decodeErr != nil || !minecraftRunnerAPIID.MatchString(input.TargetID) || input.TargetID == "local" ||
		!minecraftRemoteJobIDAPIValid(input.JobID) || input.ExpectedRevision == 0 || input.ExpectedRevision == math.MaxUint64 ||
		input.ExpectedEpoch == 0 || input.Confirmation != "EXPORT "+profileID+" TO "+input.TargetID {
		s.failMinecraftTransferExportRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusBadRequest, "invalid_transfer_export", "The exact profile, target, workflow, and placement confirmation are required")
		return
	}
	repository, ok := s.repo.(minecraftTransferExportRepository)
	if !ok || repository == nil {
		s.failMinecraftTransferExportRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export is unavailable")
		return
	}
	caller, ok := s.host.(minecraftTransferExportHostCaller)
	artifacts, artifactOK := s.minecraftTransferArtifacts.(minecraftEncryptedArtifactStore)
	if !ok || caller == nil || !artifactOK || artifacts == nil || len(s.minecraftTransferSigningPublicKey) != ed25519.PublicKeySize {
		s.failMinecraftTransferExportRequest(r.Context(), r, session, device, profileID)
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export services are unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.transfer.export.request", profileID+":"+input.TargetID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft export request could not be audited")
		return
	}
	requestCompleted := false
	defer func() {
		if !requestCompleted {
			_ = s.recordAPIAction(context.WithoutCancel(r.Context()), r, session, device,
				"minecraft.transfer.export.request", profileID+":"+input.TargetID, "failure")
		}
	}()
	requestKeyDigest := sha256.Sum256([]byte(externalKey))
	requestKey := "minecraft-export-" + hex.EncodeToString(requestKeyDigest[:])
	requestBodyHash := sha256.New()
	_, _ = requestBodyHash.Write([]byte("homeos:minecraft-transfer.export:v1\x00"))
	_, _ = requestBodyHash.Write(body)
	requestDigest := hex.EncodeToString(requestBodyHash.Sum(nil))
	requestID := r.Header.Get("X-HomeOS-Request-ID")

	// Exact published retries can be returned even after placement has moved
	// forward. Non-published retries still have to prove the live stopped gate.
	intent, lookupErr := repository.LookupMinecraftTransferExportIntent(r.Context(), session.Subject, device.ID, profileID, requestKey, requestDigest)
	if lookupErr != nil && !errors.Is(lookupErr, store.ErrMinecraftTransferNotFound) {
		s.writeMinecraftTransferExportStoreError(w, lookupErr)
		return
	}
	if s.minecraftTransferExportSlots == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export is unavailable")
		return
	}
	select {
	case s.minecraftTransferExportSlots <- struct{}{}:
		defer func() { <-s.minecraftTransferExportSlots }()
	case <-r.Context().Done():
		return
	}
	if errors.Is(lookupErr, store.ErrMinecraftTransferNotFound) {
		intent, lookupErr = repository.LookupMinecraftTransferExportIntent(r.Context(), session.Subject, device.ID, profileID, requestKey, requestDigest)
		if lookupErr != nil && !errors.Is(lookupErr, store.ErrMinecraftTransferNotFound) {
			s.writeMinecraftTransferExportStoreError(w, lookupErr)
			return
		}
	}
	if lookupErr == nil && intent.State == store.MinecraftTransferExportIntentPublished {
		transfer, err := repository.GetMinecraftTransfer(r.Context(), session.Subject, profileID, intent.TransferID)
		if err != nil || !minecraftTransferExportRetryMatchesStoredTransfer(intent, transfer) {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export recovery could not be verified")
			return
		}
		if transfer.State == store.MinecraftTransferActive {
			if err := artifacts.VerifyPreparedArtifact(minecraftTransferArtifactMetadata(transfer)); err != nil {
				writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export recovery could not be verified")
				return
			}
		}
		s.writeMinecraftTransferExportResponse(w, http.StatusOK, intent, transfer, true)
		requestCompleted = true
		return
	}
	if lookupErr != nil && !errors.Is(lookupErr, store.ErrMinecraftTransferNotFound) {
		s.writeMinecraftTransferExportStoreError(w, lookupErr)
		return
	}

	if lookupErr == nil {
		if !validMinecraftTransferExportIntentForRequest(intent, session.Subject, device.ID, profileID, input, requestKey, requestDigest) {
			writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft export conflicts with its original request")
			return
		}
		if !s.validateMinecraftTransferExportCurrent(w, r.Context(), repository, session.Subject, profileID, input, intent.RunnerID, intent.BackupID, intent.BackupSHA256, intent.BackupBytes, true) {
			return
		}
	} else {
		current, err := repository.GetMinecraftPlacement(r.Context(), session.Subject, profileID)
		if err != nil || !validMinecraftTransferExportPlacement(current, session.Subject, profileID, input) {
			writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft placement is not in the verified stopped export phase")
			return
		}
		if !s.validateMinecraftTransferExportCurrent(w, r.Context(), repository, session.Subject, profileID, input, input.TargetID,
			current.BackupID, current.BackupSHA256, current.BackupBytes, false) {
			return
		}
	}
	if !s.requireFreshStoppedMinecraftStatus(w, r.Context()) {
		return
	}
	if err := s.synchronizeMinecraftRemoteStopPlacementGate(r.Context(), session.Subject, profileID); err != nil {
		writeMinecraftRemoteStopGateRepairRequired(w)
		return
	}

	createdReplay := false
	if lookupErr != nil {
		current, err := repository.GetMinecraftPlacement(r.Context(), session.Subject, profileID)
		if err != nil || !validMinecraftTransferExportPlacement(current, session.Subject, profileID, input) {
			writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft placement changed before export")
			return
		}
		open := hostrpc.MinecraftPlacementBackupOpen{ProfileID: profileID, TargetID: input.TargetID, PlacementJobID: input.JobID,
			PlacementEpoch: input.ExpectedEpoch, BackupID: current.BackupID, SHA256: current.BackupSHA256, SizeBytes: current.BackupBytes}
		hostRequestID, err := randomMinecraftRequestID()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export source could not be verified")
			return
		}
		metadata, err := caller.CallMinecraftPlacementBackupMetadata(r.Context(), open, hostRequestID)
		if err != nil || hostrpc.ValidateMinecraftPlacementBackupResult(metadata, profileID) != nil ||
			hostrpc.ValidateMinecraftPlacementBackupRuntimeResult(metadata) != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export source could not be verified")
			return
		}
		profile, profileErr := s.selectedMinecraftExportProfile(r.Context(), profileID)
		if profileErr != nil || metadata.Family != profile.Family || metadata.GameVersion != profile.MinecraftVersion ||
			metadata.SoftwareVersion != profile.SoftwareVersion || int(metadata.JavaMajor) != profile.JavaMajorVersion {
			writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft backup metadata does not match the selected profile")
			return
		}
		runner, err := repository.GetMinecraftRunner(r.Context(), session.Subject, input.TargetID)
		if err != nil || !validMinecraftExportRunner(runner, session.Subject, input.TargetID) {
			writeError(w, http.StatusConflict, "transfer_conflict", "The selected runner recipient is unavailable")
			return
		}
		manifestID, idErr := minecraftremote.NewTransferManifestID()
		if idErr != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export is unavailable")
			return
		}
		// The runner's manifest, durable transfer row, and download URL share
		// one immutable ID. A second independently generated ID would make the
		// otherwise valid signed manifest unusable to the paired runner.
		transferID := manifestID
		transferManifest := minecraftremote.TransferManifest{Version: minecraftremote.TransferManifestVersion, ManifestID: manifestID,
			OwnerID: current.OwnerID, ProfileID: profileID, SourceID: "local", DestinationID: input.TargetID,
			Direction: "local-to-remote", Epoch: input.ExpectedEpoch, HearthsideBuild: metadata.HearthsideBuild,
			SoftwareFamily: metadata.Family, GameVersion: metadata.GameVersion, SoftwareVersion: metadata.SoftwareVersion,
			JavaMajor: metadata.JavaMajor, LaunchKind: metadata.LaunchKind, Entrypoint: metadata.Entrypoint,
			EntrypointSHA256: metadata.EntrypointSHA256,
			JobID:            input.JobID, BackupID: metadata.BackupID, ArchiveBytes: metadata.SizeBytes, ArchiveSHA256: metadata.SHA256,
			RecipientKeyID: runner.AgeBinding.RecipientKeyID, Recipient: runner.AgeBinding.Recipient,
			TransferSigningKeyID: minecraftremote.Ed25519KeyID(s.minecraftTransferSigningPublicKey), CreatedAtUnix: time.Now().UTC().Unix()}
		if err := minecraftremote.ValidateTransferManifest(transferManifest); err != nil || runner.AgeBinding.EntityID != input.TargetID ||
			runner.AgeBinding.SigningKeyID != minecraftremote.Ed25519KeyID(runner.PublicKey) ||
			minecraftremote.VerifyAgeRecipientBinding(runner.AgeBinding, runner.AgeBindingSignature, runner.PublicKey) != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "The paired runner recipient could not be verified")
			return
		}
		manifestBytes, err := json.Marshal(transferManifest)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export manifest could not be created")
			return
		}
		manifestDigest := sha256.Sum256(manifestBytes)
		signRequestID, err := randomMinecraftRequestID()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export is unavailable")
			return
		}
		signature, err := caller.CallMinecraftTransferManifestSignature(r.Context(), transferManifest, s.minecraftTransferSigningPublicKey, signRequestID)
		if err != nil || minecraftremote.VerifyTransferManifest(transferManifest, signature, s.minecraftTransferSigningPublicKey, transferManifest) != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export manifest could not be signed")
			return
		}
		audit := store.AuditEvent{RequestID: requestID, ActorSubject: session.Subject, DeviceID: device.ID,
			Action: "minecraft.transfer.create", Target: transferID, Result: "success"}
		candidate, replay, err := repository.CreateOrReplayMinecraftTransferExportIntent(r.Context(), store.MinecraftTransferExportIntentRequest{
			OwnerSubject: session.Subject, DeviceID: device.ID, RunnerID: input.TargetID, ProfileID: profileID,
			PlacementJobID: input.JobID, ExpectedRevision: input.ExpectedRevision, WorkloadEpoch: input.ExpectedEpoch,
			TransferID: transferID, ManifestID: manifestID, ManifestSHA256: hex.EncodeToString(manifestDigest[:]), ManifestJSON: manifestBytes,
			ManifestSignature: signature, BackupID: metadata.BackupID, BackupSHA256: metadata.SHA256, BackupBytes: metadata.SizeBytes,
			RequestID: requestID, RequestKey: requestKey, RequestDigest: requestDigest, Audit: audit,
		}, time.Now().UTC())
		if err != nil {
			s.writeMinecraftTransferExportStoreError(w, err)
			return
		}
		intent = candidate
		createdReplay = replay
		if !validMinecraftTransferExportIntentForRequest(intent, session.Subject, device.ID, profileID, input, requestKey, requestDigest) {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "The durable Minecraft export intent could not be verified")
			return
		}
	}

	operationCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), minecraftTransferExportTimeout)
	defer cancel()
	if intent.State == store.MinecraftTransferExportIntentRequested {
		runner, err := repository.GetMinecraftRunner(operationCtx, session.Subject, intent.RunnerID)
		if err != nil || !validMinecraftExportRunner(runner, session.Subject, intent.RunnerID) {
			writeError(w, http.StatusConflict, "transfer_conflict", "The paired runner recipient is unavailable")
			return
		}
		manifestValue, err := decodeMinecraftExportManifest(intent.ManifestJSON)
		if err != nil || minecraftremote.VerifyTransferManifest(manifestValue, intent.ManifestSignature, s.minecraftTransferSigningPublicKey, manifestValue) != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "The durable Minecraft export manifest could not be verified")
			return
		}
		streamRequestID, err := randomMinecraftRequestID()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export is unavailable")
			return
		}
		streamMetadata, stream, err := caller.StreamMinecraftPlacementBackup(operationCtx, manifestValue, intent.ManifestSignature,
			runner.AgeBinding, runner.AgeBindingSignature, s.minecraftTransferSigningPublicKey, runner.PublicKey, streamRequestID)
		if err != nil || stream == nil || hostrpc.ValidateMinecraftPlacementBackupResult(streamMetadata, profileID) != nil ||
			!minecraftPlacementBackupMetadataMatchesManifest(streamMetadata, manifestValue) {
			if stream != nil {
				_ = stream.Close()
			}
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "The exact Minecraft backup could not be encrypted")
			return
		}
		ciphertextBytes, ciphertextDigest, prepareErr := artifacts.PrepareEncryptedArtifact(intent.TransferID, stream)
		closeErr := stream.Close()
		if prepareErr != nil || closeErr != nil || ciphertextBytes == 0 || ciphertextBytes > uint64(minecraftremote.MaxEncryptedTransferBytes) ||
			!validMinecraftPlacementBackupDigest(ciphertextDigest) {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Encrypted Minecraft backup could not be staged")
			return
		}
		intent, _, err = repository.MarkMinecraftTransferExportCiphertextPrepared(operationCtx, store.MinecraftTransferExportIntentPreparedRequest{
			OwnerSubject: session.Subject, DeviceID: device.ID, ProfileID: profileID, TransferID: intent.TransferID,
			RequestDigest: requestDigest, CiphertextSHA256: ciphertextDigest, CiphertextBytes: ciphertextBytes,
		}, time.Now().UTC())
		if err != nil {
			s.writeMinecraftTransferExportStoreError(w, err)
			return
		}
	}
	if intent.State != store.MinecraftTransferExportIntentCiphertextPrepared && intent.State != store.MinecraftTransferExportIntentPublished {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export has an invalid recovery state")
		return
	}
	if intent.State == store.MinecraftTransferExportIntentPublished {
		transfer, err := repository.GetMinecraftTransfer(operationCtx, session.Subject, profileID, intent.TransferID)
		if err != nil || !minecraftTransferExportRetryMatchesStoredTransfer(intent, transfer) ||
			transfer.State == store.MinecraftTransferActive && artifacts.VerifyPreparedArtifact(minecraftTransferArtifactMetadata(transfer)) != nil {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Published Minecraft export could not be verified")
			return
		}
		s.writeMinecraftTransferExportResponse(w, http.StatusOK, intent, transfer, true)
		requestCompleted = true
		return
	}
	manifestValue, err := decodeMinecraftExportManifest(intent.ManifestJSON)
	if err != nil || minecraftremote.VerifyTransferManifest(manifestValue, intent.ManifestSignature, s.minecraftTransferSigningPublicKey, manifestValue) != nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "The durable Minecraft export manifest could not be verified")
		return
	}
	chunkCount := (intent.CiphertextBytes + uint64(minecraftremote.TransferChunkSize) - 1) / uint64(minecraftremote.TransferChunkSize)
	artifactMetadata := minecraftremote.TransferArtifactMetadata{TransferID: intent.TransferID, State: string(store.MinecraftTransferActive),
		TotalBytes: intent.CiphertextBytes, SHA256: intent.CiphertextSHA256, ExpectedChunkCount: chunkCount}
	if artifacts.VerifyPreparedArtifact(artifactMetadata) != nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "The staged encrypted Minecraft backup could not be verified")
		return
	}
	if _, err := artifacts.PromotePreparedArtifact(artifactMetadata); err != nil || artifacts.VerifyPreparedArtifact(artifactMetadata) != nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "The encrypted Minecraft backup could not be published")
		return
	}
	transfer, _, err := repository.CreateMinecraftTransfer(operationCtx, store.MinecraftTransferCreateRequest{
		OwnerSubject: session.Subject, DeviceID: device.ID, RunnerID: intent.RunnerID, ProfileID: profileID,
		PlacementJobID: intent.PlacementJobID, PlacementJobKind: string(minecraftremote.JobOffload), ExpectedRevision: intent.ExpectedRevision,
		WorkloadEpoch: intent.WorkloadEpoch, Direction: store.MinecraftTransferToRunner, TransferID: intent.TransferID,
		ManifestID: intent.ManifestID, ManifestSHA256: intent.ManifestSHA256, BackupID: intent.BackupID,
		BackupSHA256: intent.BackupSHA256, BackupBytes: intent.BackupBytes, CiphertextSHA256: intent.CiphertextSHA256,
		CiphertextBytes: intent.CiphertextBytes, RequestID: requestID, RequestKey: requestKey, RequestDigest: requestDigest,
		Audit: store.AuditEvent{RequestID: requestID, ActorSubject: session.Subject, DeviceID: device.ID,
			Action: "minecraft.transfer.create", Target: intent.TransferID, Result: "success"},
	}, time.Now().UTC())
	if err != nil {
		if err != nil {
			s.writeMinecraftTransferExportStoreError(w, err)
		} else {
			writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "The encrypted Minecraft transfer could not be activated")
		}
		return
	}
	publishedIntent, lookupErr := repository.LookupMinecraftTransferExportIntent(operationCtx, session.Subject, device.ID, profileID, requestKey, requestDigest)
	if lookupErr != nil || !minecraftTransferExportRetryMatchesStoredTransfer(publishedIntent, transfer) {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "The published Minecraft export could not be recovered")
		return
	}
	intent = publishedIntent
	status := http.StatusCreated
	if createdReplay {
		status = http.StatusOK
	}
	s.writeMinecraftTransferExportResponse(w, status, intent, transfer, createdReplay)
	requestCompleted = true
}

func (s *Server) selectedMinecraftExportProfile(ctx context.Context, profileID string) (hearthside.MinecraftServerProfile, error) {
	profiles, err := s.readMinecraftServerProfiles(ctx)
	if err != nil {
		return hearthside.MinecraftServerProfile{}, err
	}
	selected, count := selectedReadyMinecraftProfile(profiles)
	if count != 1 || selected.ProfileID != profileID || !selected.Available || selected.InstallState != "ready" {
		return hearthside.MinecraftServerProfile{}, errors.New("selected Minecraft profile is not ready")
	}
	return selected, nil
}

func (s *Server) validateMinecraftTransferExportCurrent(w http.ResponseWriter, ctx context.Context, repository minecraftTransferExportRepository,
	ownerSubject, profileID string, input minecraftTransferExportInput, runnerID, backupID, backupSHA256 string, backupBytes uint64, recovering bool) bool {
	placement, err := repository.GetMinecraftPlacement(ctx, ownerSubject, profileID)
	if err != nil || minecraftremote.ValidatePlacement(placement) != nil || placement.OwnerID == "" || placement.ProfileID != profileID ||
		placement.TargetID != runnerID || placement.JobID != input.JobID || placement.JobKind != minecraftremote.JobOffload ||
		placement.Revision != input.ExpectedRevision || placement.Epoch != input.ExpectedEpoch || placement.ActiveLocation != minecraftremote.LocationLocal ||
		placement.PendingLocation != "" || placement.RuntimeState != minecraftremote.RuntimeStopped || placement.Phase != minecraftremote.PhaseStagingTarget ||
		placement.PermitID != "" || placement.PermitExpiresAt != 0 || placement.BackupID != backupID || placement.BackupSHA256 != backupSHA256 || placement.BackupBytes != backupBytes {
		writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft placement is not the exact stopped export snapshot")
		return false
	}
	runner, err := repository.GetMinecraftRunner(ctx, ownerSubject, runnerID)
	if err != nil || !validMinecraftExportRunner(runner, ownerSubject, runnerID) {
		writeError(w, http.StatusConflict, "transfer_conflict", "The selected runner recipient is unavailable")
		return false
	}
	if _, err := s.selectedMinecraftExportProfile(ctx, profileID); err != nil {
		writeError(w, http.StatusConflict, "minecraft_profile_not_selected", "Select the requested ready local Minecraft profile before exporting")
		return false
	}
	if recovering && runnerID != input.TargetID {
		writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft export target differs from its original request")
		return false
	}
	return true
}

func validMinecraftTransferExportPlacement(placement minecraftremote.Placement, ownerSubject, profileID string, input minecraftTransferExportInput) bool {
	return minecraftremote.ValidatePlacement(placement) == nil && placement.OwnerID != "" && placement.ProfileID == profileID &&
		placement.Revision == input.ExpectedRevision && placement.Epoch == input.ExpectedEpoch && placement.JobID == input.JobID &&
		placement.JobKind == minecraftremote.JobOffload && placement.TargetID == input.TargetID && placement.ActiveLocation == minecraftremote.LocationLocal &&
		placement.PendingLocation == "" && placement.RuntimeState == minecraftremote.RuntimeStopped && placement.Phase == minecraftremote.PhaseStagingTarget &&
		placement.PermitID == "" && placement.PermitExpiresAt == 0 && minecraftRemoteJobIDAPIValid(placement.BackupID) &&
		validMinecraftPlacementBackupDigest(placement.BackupSHA256) && placement.BackupBytes > 0 && placement.BackupBytes <= uint64(minecraftremote.MaxTransferArchiveBytes)
}

func validMinecraftExportRunner(runner store.MinecraftRunner, ownerSubject, runnerID string) bool {
	return runner.ID == runnerID && runner.OwnerSubject == ownerSubject && runner.State == "active" && len(runner.PublicKey) == ed25519.PublicKeySize &&
		runner.AgeBinding.EntityID == runnerID && runner.AgeBinding.SigningKeyID == minecraftremote.Ed25519KeyID(runner.PublicKey) &&
		minecraftremote.VerifyAgeRecipientBinding(runner.AgeBinding, runner.AgeBindingSignature, runner.PublicKey) == nil
}

func validMinecraftTransferExportIntentForRequest(intent store.MinecraftTransferExportIntent, ownerSubject, deviceID, profileID string,
	input minecraftTransferExportInput, requestKey, requestDigest string) bool {
	manifestValue, err := decodeMinecraftExportManifest(intent.ManifestJSON)
	return err == nil && intent.State != "" && intent.OwnerSubject == ownerSubject && intent.DeviceID == deviceID && intent.RunnerID == input.TargetID &&
		intent.ProfileID == profileID && intent.PlacementJobID == input.JobID && intent.ExpectedRevision == input.ExpectedRevision &&
		intent.WorkloadEpoch == input.ExpectedEpoch && intent.RequestKey == requestKey && intent.RequestDigest == requestDigest &&
		intent.TransferID != "" && intent.ManifestID == manifestValue.ManifestID && intent.ManifestSHA256 == minecraftTransferExportManifestDigest(intent.ManifestJSON) &&
		intent.BackupID == manifestValue.BackupID && intent.BackupSHA256 == manifestValue.ArchiveSHA256 && intent.BackupBytes == manifestValue.ArchiveBytes
}

func decodeMinecraftExportManifest(raw []byte) (minecraftremote.TransferManifest, error) {
	var manifestValue minecraftremote.TransferManifest
	if len(raw) < 2 || len(raw) > 4096 || manifest.ValidateJSON(raw) != nil {
		return minecraftremote.TransferManifest{}, errors.New("Minecraft export manifest is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&manifestValue) != nil || minecraftremote.ValidateTransferManifest(manifestValue) != nil {
		return minecraftremote.TransferManifest{}, errors.New("Minecraft export manifest is invalid")
	}
	var extra any
	if !errors.Is(decoder.Decode(&extra), io.EOF) {
		return minecraftremote.TransferManifest{}, errors.New("Minecraft export manifest contains trailing data")
	}
	canonical, err := json.Marshal(manifestValue)
	if err != nil || !bytes.Equal(canonical, raw) {
		return minecraftremote.TransferManifest{}, errors.New("Minecraft export manifest is not canonical")
	}
	return manifestValue, nil
}

func minecraftTransferExportManifestDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func minecraftPlacementBackupMetadataMatchesManifest(metadata hostrpc.MinecraftPlacementBackupResult, manifestValue minecraftremote.TransferManifest) bool {
	baseMatch := metadata.BackupID == manifestValue.BackupID && metadata.SHA256 == manifestValue.ArchiveSHA256 &&
		metadata.SizeBytes == manifestValue.ArchiveBytes && metadata.ProfileID == manifestValue.ProfileID &&
		metadata.HearthsideBuild == manifestValue.HearthsideBuild && metadata.Family == manifestValue.SoftwareFamily &&
		metadata.GameVersion == manifestValue.GameVersion && metadata.SoftwareVersion == manifestValue.SoftwareVersion
	if !baseMatch {
		return false
	}
	if manifestValue.Version == minecraftremote.TransferManifestLegacyVersion {
		return true
	}
	return metadata.JavaMajor == manifestValue.JavaMajor && metadata.LaunchKind == manifestValue.LaunchKind &&
		metadata.Entrypoint == manifestValue.Entrypoint && metadata.EntrypointSHA256 == manifestValue.EntrypointSHA256
}

func minecraftTransferArtifactMetadata(transfer store.MinecraftTransfer) minecraftremote.TransferArtifactMetadata {
	return minecraftremote.TransferArtifactMetadata{TransferID: transfer.ID, State: string(transfer.State), TotalBytes: transfer.CiphertextBytes,
		SHA256: transfer.CiphertextSHA256, ExpectedChunkCount: transfer.ExpectedChunkCount}
}

func minecraftTransferExportRetryMatchesStoredTransfer(intent store.MinecraftTransferExportIntent, transfer store.MinecraftTransfer) bool {
	return intent.State == store.MinecraftTransferExportIntentPublished && transfer.ID == intent.TransferID &&
		transfer.OwnerSubject == intent.OwnerSubject && transfer.RunnerID == intent.RunnerID && transfer.ProfileID == intent.ProfileID &&
		transfer.PlacementJobID == intent.PlacementJobID && transfer.PlacementJobKind == string(minecraftremote.JobOffload) &&
		transfer.WorkloadEpoch == intent.WorkloadEpoch && transfer.Direction == store.MinecraftTransferToRunner && transfer.ManifestID == intent.ManifestID &&
		transfer.ManifestSHA256 == intent.ManifestSHA256 && transfer.BackupID == intent.BackupID && transfer.BackupSHA256 == intent.BackupSHA256 &&
		transfer.BackupBytes == intent.BackupBytes && transfer.CiphertextSHA256 == intent.CiphertextSHA256 && transfer.CiphertextBytes == intent.CiphertextBytes &&
		transfer.ExpectedChunkCount > 0 &&
		(transfer.State == store.MinecraftTransferActive || transfer.State == store.MinecraftTransferDownloaded)
}

func (s *Server) writeMinecraftTransferExportResponse(w http.ResponseWriter, status int, intent store.MinecraftTransferExportIntent,
	transfer store.MinecraftTransfer, replayed bool) {
	manifestValue, err := decodeMinecraftExportManifest(intent.ManifestJSON)
	if err != nil || minecraftremote.VerifyTransferManifest(manifestValue, intent.ManifestSignature, s.minecraftTransferSigningPublicKey, manifestValue) != nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft export manifest could not be verified")
		return
	}
	writeJSON(w, status, minecraftTransferExportResponse{TransferID: transfer.ID, ProfileID: transfer.ProfileID, RunnerID: transfer.RunnerID,
		State: transfer.State, Manifest: manifestValue, ManifestSignature: intent.ManifestSignature, CiphertextSHA256: transfer.CiphertextSHA256,
		CiphertextBytes: transfer.CiphertextBytes, ExpectedChunkCount: transfer.ExpectedChunkCount, Replayed: replayed})
}

func (s *Server) getMinecraftTransferManifest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	runnerID, transferID := r.PathValue("runnerID"), r.PathValue("transferID")
	if !minecraftRunnerAPIID.MatchString(runnerID) || runnerID == "local" || !minecraftRemoteJobIDAPIValid(transferID) {
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft transfer was not found")
		return
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" || !minecraftTransferDownloadHasNoBody(r) {
		writeError(w, http.StatusBadRequest, "invalid_transfer_manifest", "Minecraft manifest requests must be signed, query-free, and bodyless")
		return
	}
	if len(s.minecraftTransferSigningPublicKey) != ed25519.PublicKeySize {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer manifests are unavailable")
		return
	}
	repository, ok := s.repo.(minecraftTransferExportRepository)
	if !ok || repository == nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer manifests are unavailable")
		return
	}
	request, authentication, ok := s.authenticateMinecraftRunnerControlRequest(w, r, nil)
	if !ok {
		return
	}
	if authentication.RunnerID != runnerID {
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
		return
	}
	manifestBytes, signature, err := repository.ReadMinecraftTransferExportManifest(r.Context(), store.MinecraftTransferManifestReadRequest{
		Proof: minecraftRunnerNodeProof(authentication.RunnerID, request), ID: transferID}, time.Now().UTC())
	if err != nil {
		s.writeMinecraftTransferExportStoreError(w, err)
		return
	}
	manifestValue, err := decodeMinecraftExportManifest(manifestBytes)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer manifest could not be verified")
		return
	}
	transfer, transferErr := repository.GetMinecraftTransfer(r.Context(), authentication.OwnerSubject, manifestValue.ProfileID, transferID)
	placement, placementErr := repository.GetMinecraftPlacement(r.Context(), authentication.OwnerSubject, manifestValue.ProfileID)
	runner, runnerErr := repository.GetMinecraftRunner(r.Context(), authentication.OwnerSubject, runnerID)
	if transferErr != nil || placementErr != nil || runnerErr != nil || transfer.ID != transferID || transfer.RunnerID != runnerID ||
		transfer.ManifestSHA256 != minecraftTransferExportManifestDigest(manifestBytes) || !minecraftTransferIntentMatchesReadManifest(transfer, placement, runner, manifestValue) {
		writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft transfer manifest no longer matches its active placement")
		return
	}
	expected := manifestValue
	expected.ManifestID = transfer.ManifestID
	expected.OwnerID = placement.OwnerID
	expected.ProfileID = transfer.ProfileID
	expected.SourceID = "local"
	expected.DestinationID = transfer.RunnerID
	expected.Direction = "local-to-remote"
	expected.Epoch = transfer.WorkloadEpoch
	expected.JobID = transfer.PlacementJobID
	expected.BackupID = transfer.BackupID
	expected.ArchiveSHA256 = transfer.BackupSHA256
	expected.ArchiveBytes = transfer.BackupBytes
	expected.RecipientKeyID = runner.AgeBinding.RecipientKeyID
	expected.Recipient = runner.AgeBinding.Recipient
	expected.TransferSigningKeyID = minecraftremote.Ed25519KeyID(s.minecraftTransferSigningPublicKey)
	if minecraftremote.VerifyTransferManifest(manifestValue, signature, s.minecraftTransferSigningPublicKey, expected) != nil {
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer manifest signature is invalid")
		return
	}
	writeJSON(w, http.StatusOK, minecraftTransferManifestResponse{Manifest: manifestValue, Signature: signature, TransferID: transfer.ID,
		CiphertextBytes: transfer.CiphertextBytes, CiphertextSHA256: transfer.CiphertextSHA256, ChunkCount: transfer.ExpectedChunkCount})
}

func minecraftTransferIntentMatchesReadManifest(transfer store.MinecraftTransfer, placement minecraftremote.Placement,
	runner store.MinecraftRunner, manifestValue minecraftremote.TransferManifest) bool {
	return transfer.State == store.MinecraftTransferActive && transfer.Direction == store.MinecraftTransferToRunner &&
		transfer.PlacementJobKind == string(minecraftremote.JobOffload) && transfer.ProfileID == placement.ProfileID &&
		placement.ProfileID == manifestValue.ProfileID && placement.OwnerID == manifestValue.OwnerID && placement.Revision > 0 &&
		placement.JobID == transfer.PlacementJobID && placement.TargetID == transfer.RunnerID && placement.JobKind == minecraftremote.JobOffload &&
		placement.ActiveLocation == minecraftremote.LocationLocal && placement.PendingLocation == "" && placement.RuntimeState == minecraftremote.RuntimeStopped &&
		placement.Phase == minecraftremote.PhaseStagingTarget && placement.Epoch == transfer.WorkloadEpoch &&
		placement.BackupID == transfer.BackupID && placement.BackupSHA256 == transfer.BackupSHA256 && placement.BackupBytes == transfer.BackupBytes &&
		validMinecraftExportRunner(runner, transfer.OwnerSubject, transfer.RunnerID) && runner.ID == manifestValue.DestinationID &&
		transfer.ManifestID == manifestValue.ManifestID && transfer.ManifestSHA256 == minecraftTransferExportManifestDigestFromManifest(manifestValue) &&
		manifestValue.SourceID == "local" && manifestValue.Direction == "local-to-remote" && manifestValue.Epoch == transfer.WorkloadEpoch &&
		manifestValue.JobID == transfer.PlacementJobID && manifestValue.BackupID == transfer.BackupID &&
		manifestValue.ArchiveSHA256 == transfer.BackupSHA256 && manifestValue.ArchiveBytes == transfer.BackupBytes
}

func minecraftTransferExportManifestDigestFromManifest(manifestValue minecraftremote.TransferManifest) string {
	encoded, err := json.Marshal(manifestValue)
	if err != nil {
		return ""
	}
	return minecraftTransferExportManifestDigest(encoded)
}

func (s *Server) writeMinecraftTransferExportStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrMinecraftTransferNotFound):
		writeError(w, http.StatusNotFound, "transfer_not_found", "Minecraft transfer was not found")
	case errors.Is(err, store.ErrMinecraftTransferConflict):
		writeError(w, http.StatusConflict, "transfer_conflict", "Minecraft transfer conflicts with current placement or an earlier request")
	case errors.Is(err, store.ErrMinecraftTransferCapacityExceeded):
		writeError(w, http.StatusInsufficientStorage, "transfer_capacity_exceeded", "Minecraft transfer storage capacity is unavailable")
	case errors.Is(err, store.ErrMinecraftRunnerNonceReplay):
		writeError(w, http.StatusForbidden, "runner_request_rejected", "Minecraft runner request could not be verified")
	default:
		writeError(w, http.StatusServiceUnavailable, "transfer_unavailable", "Minecraft transfer is unavailable")
	}
}

func (s *Server) failMinecraftTransferExportRequest(ctx context.Context, r *http.Request, session auth.Session, device store.Device, target string) {
	if target == "" {
		target = "minecraft-server-profile"
	}
	_ = s.recordAPIAction(ctx, r, session, device, "minecraft.transfer.export.request", target, "failure")
}
