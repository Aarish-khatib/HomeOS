package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

// MinecraftTargetStageCommitRequest contains runner authentication already
// checked by the API and a target receipt whose signature is rechecked against
// the current pin inside the same transaction as transfer and placement CAS.
type MinecraftTargetStageCommitRequest struct {
	OwnerSubject string
	RunnerID     string
	TransferID   string
	RequestID    string
	Proof        MinecraftPlacementNodeProof
	Receipt      minecraftremote.MinecraftTargetStageReceiptEnvelope
}

// CommitMinecraftTargetStage verifies the currently pinned Hearthside key and
// exact downloaded transfer, consumes the runner nonce, advances the existing
// placement state machine, and stores the evidence digest and audit atomically.
func (s *Store) CommitMinecraftTargetStage(ctx context.Context, request MinecraftTargetStageCommitRequest, now time.Time) (MinecraftPlacementJob, bool, error) {
	if ctx == nil || now.IsZero() || !validWorkerOwner(request.OwnerSubject) ||
		!validMinecraftRunnerID(request.RunnerID) || request.RunnerID == "local" ||
		!minecraftTransferIDPattern.MatchString(request.TransferID) || !validWorkerText(request.RequestID, 128) ||
		request.Proof.RunnerID != request.RunnerID || request.Proof.RequestID != request.RequestID || request.Proof.SignedAt.IsZero() ||
		request.Receipt.Receipt.TargetID != request.RunnerID || request.Receipt.Receipt.TransferID != request.TransferID {
		return MinecraftPlacementJob{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft target-stage transaction could not start")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM minecraft_runner_nonces WHERE expires_at<=?`, timestamp(now)); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft runner nonces could not be pruned")
	}
	var expectedRevision, expectedEpoch, intentBackupBytes uint64
	var intentDevice, intentRunner, intentJobID, intentManifestID, intentManifestDigest, intentBackupID, intentBackupDigest, intentOwner, intentProfile string
	var intentManifestJSON []byte
	err = tx.QueryRowContext(ctx, `SELECT owner_subject,device_id,runner_id,profile_id,placement_job_id,expected_revision,workload_epoch,
		manifest_id,manifest_sha256,manifest_json,backup_id,backup_sha256,backup_bytes FROM minecraft_transfer_export_intents
		WHERE transfer_id=?`, request.TransferID).Scan(&intentOwner, &intentDevice, &intentRunner, &intentProfile,
		&intentJobID, &expectedRevision, &expectedEpoch, &intentManifestID, &intentManifestDigest, &intentManifestJSON,
		&intentBackupID, &intentBackupDigest, &intentBackupBytes)
	if err != nil || intentOwner != request.OwnerSubject || intentRunner != request.RunnerID ||
		intentProfile != request.Receipt.Receipt.ProfileID || !validRecoveryDeviceID(intentDevice) {
		return MinecraftPlacementJob{}, false, ErrMinecraftTransferConflict
	}
	if err := requireMinecraftPlacementActor(ctx, tx, request.OwnerSubject, intentDevice, now); err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	if err := requireMinecraftPlacementTarget(ctx, tx, request.OwnerSubject, request.RunnerID); err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	var publicKey []byte
	var pinnedKeyID string
	if err := tx.QueryRowContext(ctx, `SELECT public_key,key_id FROM minecraft_target_attestation_keys
		WHERE owner_subject=? AND runner_id=?`, request.OwnerSubject, request.RunnerID).Scan(&publicKey, &pinnedKeyID); err != nil {
		return MinecraftPlacementJob{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	if len(publicKey) != 32 || minecraftremote.Ed25519KeyID(publicKey) != pinnedKeyID ||
		request.Receipt.Receipt.KeyID != pinnedKeyID || minecraftremote.VerifyMinecraftTargetStageReceipt(request.Receipt, publicKey) != nil {
		return MinecraftPlacementJob{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	canonicalReceipt, err := minecraftremote.CanonicalMinecraftTargetStageReceipt(request.Receipt.Receipt)
	if err != nil {
		return MinecraftPlacementJob{}, false, ErrMinecraftTargetAttestationUnavailable
	}
	receiptDigestBytes := sha256.Sum256(canonicalReceipt)
	receiptDigest := hex.EncodeToString(receiptDigestBytes[:])
	requestKey := "minecraft-target-stage-" + request.TransferID
	requestDigest := receiptDigest

	transfer, err := scanMinecraftTransfer(tx.QueryRowContext(ctx, minecraftTransferSelect+
		` WHERE owner_subject=? AND profile_id=? AND transfer_id=?`, request.OwnerSubject,
		request.Receipt.Receipt.ProfileID, request.TransferID))
	if err != nil || validateMinecraftTransferReservation(ctx, tx, transfer) != nil {
		return MinecraftPlacementJob{}, false, ErrMinecraftTransferConflict
	}
	manifest, manifestErr := decodeCanonicalMinecraftTransferManifest(intentManifestJSON)
	if intentProfile != transfer.ProfileID || intentJobID != transfer.PlacementJobID || expectedEpoch != transfer.WorkloadEpoch ||
		intentManifestID != transfer.ManifestID || intentManifestDigest != transfer.ManifestSHA256 ||
		intentBackupID != transfer.BackupID || intentBackupDigest != transfer.BackupSHA256 || intentBackupBytes != transfer.BackupBytes ||
		manifestErr != nil || !minecraftTargetStageReceiptMatchesManifest(request.Receipt.Receipt, manifest) {
		return MinecraftPlacementJob{}, false, ErrMinecraftTransferConflict
	}
	receipt := request.Receipt.Receipt
	if transfer.RunnerID != request.RunnerID || transfer.ProfileID != receipt.ProfileID ||
		transfer.Direction != MinecraftTransferToRunner || transfer.State != MinecraftTransferDownloaded ||
		transfer.PlacementJobKind != string(minecraftremote.JobOffload) || transfer.PlacementJobID != receipt.PlacementJobID ||
		transfer.WorkloadEpoch != receipt.PlacementEpoch || transfer.ManifestID != receipt.ManifestID ||
		transfer.ManifestSHA256 != receipt.ManifestDigest || transfer.BackupID != receipt.SourceBackupID ||
		transfer.BackupSHA256 != receipt.SourceBackupSHA256 || transfer.BackupBytes != receipt.SourceBackupBytes {
		return MinecraftPlacementJob{}, false, ErrMinecraftTransferConflict
	}
	transition := MinecraftPlacementTransitionRequest{
		OwnerSubject: request.OwnerSubject, DeviceID: intentDevice, ProfileID: receipt.ProfileID,
		RequestID: request.RequestID, RequestKey: requestKey, RequestDigest: requestDigest,
		ExpectedRevision: expectedRevision, ExpectedEpoch: expectedEpoch,
		ExpectedJobID: receipt.PlacementJobID, ExpectedJobKind: minecraftremote.JobOffload,
		Action: minecraftremote.ActionTargetStaged,
		Evidence: minecraftremote.PlacementEvidence{
			OwnerID: receipt.OwnerID, ProfileID: receipt.ProfileID, TargetID: receipt.TargetID,
			JobID: receipt.PlacementJobID, Epoch: receipt.PlacementEpoch, CandidateStaged: true, RemoteStopped: true,
			TargetReady: receipt.Version == minecraftremote.MinecraftTargetStageReceiptVersion, TargetProfileID: receipt.TargetProfileID,
			BackupID: receipt.SourceBackupID, BackupSHA256: receipt.SourceBackupSHA256, BackupBytes: receipt.SourceBackupBytes,
		},
		NodeProof: &request.Proof,
	}
	if existing, replay, err := findMinecraftPlacementIdempotency(ctx, tx, request.OwnerSubject, receipt.ProfileID,
		requestKey, requestDigest, intentDevice, string(minecraftremote.ActionTargetStaged), expectedRevision,
		expectedEpoch, receipt.PlacementJobID, string(minecraftremote.JobOffload)); err != nil || replay {
		if err != nil {
			return MinecraftPlacementJob{}, false, err
		}
		if err := acceptMinecraftRunnerNonceTx(ctx, tx, request.OwnerSubject, request.RunnerID, request.RequestID, request.Proof.SignedAt, now); err != nil {
			return MinecraftPlacementJob{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return MinecraftPlacementJob{}, false, errors.New("Minecraft target-stage replay transaction could not commit")
		}
		return existing, true, nil
	}
	current, err := scanMinecraftPlacement(tx.QueryRowContext(ctx, `SELECT placement_json,revision,epoch,phase,active_location,target_id,placement_job_id,placement_job_kind,
		(SELECT minecraft_owner_id FROM household_users WHERE subject=homeos_minecraft_placements.owner_subject)
		FROM homeos_minecraft_placements WHERE owner_subject=? AND profile_id=?`, request.OwnerSubject, receipt.ProfileID), request.OwnerSubject, receipt.ProfileID)
	if err != nil {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementNotFound
	}
	if current.Revision != expectedRevision || current.Epoch != expectedEpoch || current.JobID != receipt.PlacementJobID ||
		current.JobKind != minecraftremote.JobOffload || current.OwnerID != receipt.OwnerID ||
		!minecraftTransferPlacementIsCurrent(transfer, current) {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementConflict
	}
	evidence := transition.Evidence
	evidence.Now = now
	next, err := minecraftremote.AdvancePlacement(current, transition.Action, evidence)
	if err != nil || minecraftremote.ValidatePlacement(next) != nil {
		return MinecraftPlacementJob{}, false, fmt.Errorf("Minecraft target-stage transition rejected: %w", ErrMinecraftPlacementConflict)
	}
	if err := acceptMinecraftRunnerNonceTx(ctx, tx, request.OwnerSubject, request.RunnerID, request.RequestID, request.Proof.SignedAt, now); err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	placementJSON, err := json.Marshal(next)
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("next Minecraft placement could not be encoded")
	}
	updated, err := tx.ExecContext(ctx, `UPDATE homeos_minecraft_placements SET placement_json=?,revision=?,epoch=?,phase=?,active_location=?,target_id=?,placement_job_id=?,placement_job_kind=?,updated_at=?
		WHERE owner_subject=? AND profile_id=? AND revision=? AND epoch=? AND phase=? AND active_location=? AND target_id=? AND placement_job_id=? AND placement_job_kind=?`,
		string(placementJSON), next.Revision, next.Epoch, next.Phase, next.ActiveLocation, next.TargetID, next.JobID, next.JobKind, timestamp(now),
		request.OwnerSubject, receipt.ProfileID, current.Revision, current.Epoch, current.Phase, current.ActiveLocation, current.TargetID, current.JobID, current.JobKind)
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement compare-and-swap failed")
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return MinecraftPlacementJob{}, false, ErrMinecraftPlacementConflict
	}
	workflowID, workflowKind, err := minecraftPlacementWorkflow(ctx, tx, transition, current, next)
	if err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	jobID, err := newMinecraftPlacementJobID()
	if err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft placement job ID could not be generated")
	}
	job := MinecraftPlacementJob{
		ID: jobID, ProfileID: receipt.ProfileID, RequestID: request.RequestID,
		Action: string(minecraftremote.ActionTargetStaged), State: minecraftPlacementJobState(minecraftremote.ActionTargetStaged, next),
		WorkflowID: workflowID, WorkflowKind: workflowKind, PlacementJobID: next.JobID,
		PlacementJobKind: next.JobKind, PriorWorkloadEpoch: current.Epoch, WorkloadEpoch: next.Epoch,
		ResultingRevision: next.Revision, ResultPlacement: next, CreatedAt: now, UpdatedAt: now,
		ReceiptDigest: receiptDigest,
		ownerSubject:  request.OwnerSubject, deviceID: intentDevice, requestKey: requestKey,
		requestDigest: requestDigest, expectedRevision: expectedRevision, expectedEpoch: expectedEpoch,
		expectedJobID: receipt.PlacementJobID, expectedJobKind: minecraftremote.JobOffload,
	}
	if err := insertMinecraftPlacementJob(ctx, tx, job, expectedRevision, expectedEpoch,
		receipt.PlacementJobID, string(minecraftremote.JobOffload), requestDigest, requestKey); err != nil {
		return MinecraftPlacementJob{}, false, err
	}
	if err := insertAuditTx(ctx, tx, AuditEvent{
		RequestID: request.RequestID, ActorSubject: request.OwnerSubject, DeviceID: intentDevice,
		Action: "minecraft.placement.transition", Target: receipt.ProfileID, Result: "success",
	}); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft target-stage transition audit could not be recorded")
	}
	if err := insertAuditTx(ctx, tx, AuditEvent{
		RequestID: request.RequestID, ActorSubject: request.OwnerSubject, DeviceID: intentDevice,
		Action: "minecraft.placement.target_stage_receipt", Target: request.TransferID + ":" + receiptDigest, Result: "success",
	}); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft target-stage evidence audit could not be recorded")
	}
	if err := tx.Commit(); err != nil {
		return MinecraftPlacementJob{}, false, errors.New("Minecraft target-stage transaction could not commit")
	}
	return job, false, nil
}

func minecraftTargetStageReceiptMatchesManifest(receipt minecraftremote.MinecraftTargetStageReceipt,
	manifest minecraftremote.TransferManifest) bool {
	if manifest.Version == minecraftremote.TransferManifestLegacyVersion {
		return receipt.Version == minecraftremote.MinecraftTargetStageReceiptLegacyVersion &&
			receipt.SoftwareFamily == "" && receipt.GameVersion == "" && receipt.SoftwareVersion == "" && receipt.JavaMajor == 0 &&
			receipt.LaunchKind == "" && receipt.Entrypoint == "" && receipt.EntrypointSHA256 == ""
	}
	if manifest.Version != minecraftremote.TransferManifestVersion ||
		(receipt.Version != minecraftremote.MinecraftTargetStageReceiptRuntimeVersion && receipt.Version != minecraftremote.MinecraftTargetStageReceiptVersion) ||
		receipt.SoftwareFamily != manifest.SoftwareFamily || receipt.GameVersion != manifest.GameVersion ||
		receipt.SoftwareVersion != manifest.SoftwareVersion || receipt.JavaMajor != manifest.JavaMajor ||
		receipt.LaunchKind != manifest.LaunchKind || receipt.Entrypoint != manifest.Entrypoint ||
		receipt.EntrypointSHA256 != manifest.EntrypointSHA256 {
		return false
	}
	if receipt.Version == minecraftremote.MinecraftTargetStageReceiptVersion {
		manifestRuntimeDigest, err := minecraftremote.MinecraftRuntimeContractSHA256(manifest.SoftwareFamily, manifest.GameVersion,
			manifest.SoftwareVersion, manifest.JavaMajor, manifest.LaunchKind, manifest.Entrypoint, manifest.EntrypointSHA256)
		return err == nil && receipt.TargetProfileID == receipt.CandidateID && receipt.RuntimeContractSHA256 == manifestRuntimeDigest
	}
	return true
}
