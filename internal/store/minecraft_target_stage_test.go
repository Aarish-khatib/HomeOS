package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestCommitMinecraftTargetStageBindsPinnedReceiptTransferPlacementAndNonce(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	request.ManifestID = request.TransferID
	created, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	remover := &testMinecraftTransferArtifactRemover{expectedID: created.ID}
	if _, replay, err := db.CompleteMinecraftTransferDownload(ctx, remover, MinecraftTransferDownloadCompleteRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second)), ID: created.ID,
		CiphertextBytes: created.CiphertextBytes, CiphertextSHA256: created.CiphertextSHA256,
	}, now.Add(5*time.Second)); err != nil || replay {
		t.Fatalf("mark transfer downloaded replay=%v err=%v", replay, err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	pin := targetAttestationTestRequest(request.OwnerSubject, request.DeviceID, request.RunnerID, publicKey,
		"target-stage-pin-idempotency-00001", "target-stage-pin", now.Add(5*time.Second))
	pin.Audit = targetAttestationTestAudit(pin, "minecraft.target_attestation_key.pin")
	if _, replay, err := db.PinMinecraftTargetAttestationKey(ctx, pin); err != nil || replay {
		t.Fatalf("pin target key replay=%v err=%v", replay, err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	receipt := minecraftremote.MinecraftTargetStageReceipt{Version: minecraftremote.MinecraftTargetStageReceiptVersion, Purpose: minecraftremote.MinecraftTargetStagePurpose,
		KeyID: minecraftremote.Ed25519KeyID(publicKey), OwnerID: placement.OwnerID, ProfileID: request.ProfileID,
		TargetID: request.RunnerID, PlacementJobID: created.PlacementJobID, PlacementEpoch: created.WorkloadEpoch,
		TransferID: created.ID, ManifestID: created.ManifestID, ManifestDigest: created.ManifestSHA256,
		SourceBackupID: created.BackupID, SourceBackupSHA256: created.BackupSHA256, SourceBackupBytes: created.BackupBytes,
		SoftwareFamily: "paper", GameVersion: "1.21.1", SoftwareVersion: "1.21.1", JavaMajor: 25,
		LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("e", 64),
		CandidateID: "target-" + strings.Repeat("1", 24), CandidateTreeSHA256: strings.Repeat("2", 64),
		TargetProfileID: "target-" + strings.Repeat("1", 24), MemoryMiB: 2048,
		CandidateState: "ready", IssuedAtUnix: now.Add(6 * time.Second).Unix()}
	receipt.RuntimeContractSHA256, err = minecraftremote.MinecraftRuntimeContractSHA256(receipt.SoftwareFamily, receipt.GameVersion,
		receipt.SoftwareVersion, receipt.JavaMajor, receipt.LaunchKind, receipt.Entrypoint, receipt.EntrypointSHA256)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := minecraftremote.CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil {
		t.Fatalf("canonical receipt: %v", err)
	}
	envelope := minecraftremote.MinecraftTargetStageReceiptEnvelope{Receipt: receipt,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, canonical))}
	requestID := strings.Repeat("d", 32)
	commitRequest := MinecraftTargetStageCommitRequest{OwnerSubject: request.OwnerSubject, RunnerID: request.RunnerID,
		TransferID: created.ID, RequestID: requestID,
		Proof:   MinecraftPlacementNodeProof{RunnerID: request.RunnerID, RequestID: requestID, SignedAt: now.Add(6 * time.Second)},
		Receipt: envelope}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_target_stage_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.placement.transition' AND NEW.target='survival-world'
		BEGIN SELECT RAISE(ABORT,'forced target-stage audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CommitMinecraftTargetStage(ctx, commitRequest, now.Add(6*time.Second)); err == nil {
		t.Fatal("target stage committed despite forced audit failure")
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_target_stage_audit`); err != nil {
		t.Fatal(err)
	}
	unchanged, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil || unchanged.Revision != placement.Revision || unchanged.Phase != minecraftremote.PhaseStagingTarget {
		t.Fatalf("failed receipt transaction changed placement=%#v err=%v", unchanged, err)
	}
	var stagedJobs, consumedNonces int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_placement_jobs WHERE owner_subject=? AND profile_id=? AND action='target-staged'`,
		request.OwnerSubject, request.ProfileID).Scan(&stagedJobs); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id=? AND request_id=?`,
		request.RunnerID, requestID).Scan(&consumedNonces); err != nil {
		t.Fatal(err)
	}
	if stagedJobs != 0 || consumedNonces != 0 {
		t.Fatalf("failed target-stage receipt transaction left job=%d nonce=%d", stagedJobs, consumedNonces)
	}
	job, replay, err := db.CommitMinecraftTargetStage(ctx, commitRequest, now.Add(6*time.Second))
	if err != nil || replay || job.Action != string(minecraftremote.ActionTargetStaged) ||
		job.ResultPlacement.Phase != minecraftremote.PhaseTargetStaged || job.ResultPlacement.RuntimeState != minecraftremote.RuntimeStopped ||
		job.ResultPlacement.ActiveLocation != minecraftremote.LocationLocal || job.ResultPlacement.TargetProfileID != receipt.CandidateID || job.ReceiptDigest == "" {
		t.Fatalf("target stage commit=%#v replay=%v err=%v", job, replay, err)
	}
	persisted, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil || persisted.TargetProfileID != receipt.CandidateID || persisted.Phase != minecraftremote.PhaseTargetStaged {
		t.Fatalf("v3 target profile identity was not durably persisted: placement=%#v err=%v", persisted, err)
	}
	var nonceCount, auditCount int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_runner_nonces WHERE runner_id=? AND request_id=?`,
		request.RunnerID, requestID).Scan(&nonceCount); err != nil || nonceCount != 1 {
		t.Fatalf("committed runner nonce count=%d err=%v", nonceCount, err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.target_stage_receipt' AND target=?`,
		created.ID+":"+job.ReceiptDigest).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("receipt audit count=%d err=%v", auditCount, err)
	}
	freshRetry := commitRequest
	freshRetry.RequestID = strings.Repeat("e", 32)
	freshRetry.Proof.RequestID = freshRetry.RequestID
	freshRetry.Proof.SignedAt = now.Add(7 * time.Second)
	replayedJob, replay, err := db.CommitMinecraftTargetStage(ctx, freshRetry, now.Add(7*time.Second))
	if err != nil || !replay || replayedJob.ID != job.ID {
		t.Fatalf("fresh target receipt retry=%#v replay=%v err=%v", replayedJob, replay, err)
	}
	if _, _, err := db.CommitMinecraftTargetStage(ctx, freshRetry, now.Add(8*time.Second)); !errors.Is(err, ErrMinecraftRunnerNonceReplay) {
		t.Fatalf("reused runner nonce accepted: %v", err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.placement.target_stage_receipt' AND target=?`,
		created.ID+":"+job.ReceiptDigest).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("receipt audit duplicated on replay: count=%d err=%v", auditCount, err)
	}
}

func TestCommitMinecraftTargetStageRejectsWrongTransferAndSignature(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	request.ManifestID = request.TransferID
	created, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	remover := &testMinecraftTransferArtifactRemover{expectedID: created.ID}
	if _, _, err := db.CompleteMinecraftTransferDownload(ctx, remover, MinecraftTransferDownloadCompleteRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second)), ID: created.ID,
		CiphertextBytes: created.CiphertextBytes, CiphertextSHA256: created.CiphertextSHA256,
	}, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	pin := targetAttestationTestRequest(request.OwnerSubject, request.DeviceID, request.RunnerID, publicKey,
		"target-stage-reject-pin-idempotency-1", "target-stage-reject-pin", now.Add(5*time.Second))
	pin.Audit = targetAttestationTestAudit(pin, "minecraft.target_attestation_key.pin")
	if _, _, err := db.PinMinecraftTargetAttestationKey(ctx, pin); err != nil {
		t.Fatal(err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	receipt := minecraftremote.MinecraftTargetStageReceipt{Version: minecraftremote.MinecraftTargetStageReceiptRuntimeVersion, Purpose: minecraftremote.MinecraftTargetStagePurpose,
		KeyID: minecraftremote.Ed25519KeyID(publicKey), OwnerID: placement.OwnerID, ProfileID: request.ProfileID,
		TargetID: request.RunnerID, PlacementJobID: created.PlacementJobID, PlacementEpoch: created.WorkloadEpoch,
		TransferID: created.ID, ManifestID: created.ManifestID, ManifestDigest: created.ManifestSHA256,
		SourceBackupID: created.BackupID, SourceBackupSHA256: created.BackupSHA256, SourceBackupBytes: created.BackupBytes,
		SoftwareFamily: "paper", GameVersion: "1.21.1", SoftwareVersion: "1.21.1", JavaMajor: 25,
		LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("e", 64),
		CandidateID: "target-" + strings.Repeat("3", 24), CandidateTreeSHA256: strings.Repeat("4", 64),
		CandidateState: "installing", IssuedAtUnix: now.Add(6 * time.Second).Unix()}
	canonical, err := minecraftremote.CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	envelope := minecraftremote.MinecraftTargetStageReceiptEnvelope{Receipt: receipt,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, canonical))}
	requestID := strings.Repeat("d", 32)
	commitRequest := MinecraftTargetStageCommitRequest{OwnerSubject: request.OwnerSubject, RunnerID: request.RunnerID,
		TransferID: created.ID, RequestID: requestID,
		Proof:   MinecraftPlacementNodeProof{RunnerID: request.RunnerID, RequestID: requestID, SignedAt: now.Add(6 * time.Second)},
		Receipt: envelope}
	wrongTransfer := commitRequest
	wrongTransfer.TransferID = strings.Repeat("9", 32)
	if _, _, err := db.CommitMinecraftTargetStage(ctx, wrongTransfer, now.Add(6*time.Second)); !errors.Is(err, ErrMinecraftTargetAttestationUnavailable) {
		t.Fatalf("receipt for another transfer accepted: %v", err)
	}
	badSignature := commitRequest
	badSignature.Receipt.Signature = strings.Repeat("A", 86)
	if _, _, err := db.CommitMinecraftTargetStage(ctx, badSignature, now.Add(6*time.Second)); !errors.Is(err, ErrMinecraftTargetAttestationUnavailable) {
		t.Fatalf("invalid target signature accepted: %v", err)
	}
	current, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil || current.Phase != minecraftremote.PhaseStagingTarget || current.Revision != placement.Revision {
		t.Fatalf("rejected receipt changed placement=%#v err=%v", current, err)
	}
}

func TestCommitMinecraftTargetStageV2StagesWithoutTargetReady(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	request, _ := setupMinecraftTransferToRunner(t, db, now)
	request.ManifestID = request.TransferID
	transfer, _, err := createTestMinecraftTransfer(t, db, &request, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	remover := &testMinecraftTransferArtifactRemover{expectedID: transfer.ID}
	if _, replay, err := db.CompleteMinecraftTransferDownload(ctx, remover, MinecraftTransferDownloadCompleteRequest{
		Proof: runnerProof(request.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second)), ID: transfer.ID,
		CiphertextBytes: transfer.CiphertextBytes, CiphertextSHA256: transfer.CiphertextSHA256,
	}, now.Add(5*time.Second)); err != nil || replay {
		t.Fatalf("mark transfer downloaded replay=%v err=%v", replay, err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateKey)
	pin := targetAttestationTestRequest(request.OwnerSubject, request.DeviceID, request.RunnerID, publicKey,
		"target-stage-v2-pin-idempotency-01", "target-stage-v2-pin", now.Add(5*time.Second))
	pin.Audit = targetAttestationTestAudit(pin, "minecraft.target_attestation_key.pin")
	if _, replay, err := db.PinMinecraftTargetAttestationKey(ctx, pin); err != nil || replay {
		t.Fatalf("pin target key replay=%v err=%v", replay, err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	receipt := minecraftremote.MinecraftTargetStageReceipt{Version: minecraftremote.MinecraftTargetStageReceiptRuntimeVersion,
		Purpose: minecraftremote.MinecraftTargetStagePurpose, KeyID: minecraftremote.Ed25519KeyID(publicKey),
		OwnerID: placement.OwnerID, ProfileID: request.ProfileID, TargetID: request.RunnerID,
		PlacementJobID: transfer.PlacementJobID, PlacementEpoch: transfer.WorkloadEpoch,
		TransferID: transfer.ID, ManifestID: transfer.ManifestID, ManifestDigest: transfer.ManifestSHA256,
		SourceBackupID: transfer.BackupID, SourceBackupSHA256: transfer.BackupSHA256, SourceBackupBytes: transfer.BackupBytes,
		SoftwareFamily: "paper", GameVersion: "1.21.1", SoftwareVersion: "1.21.1", JavaMajor: 25,
		LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("e", 64),
		CandidateID: "target-" + strings.Repeat("8", 24), CandidateTreeSHA256: strings.Repeat("9", 64),
		CandidateState: "installing", IssuedAtUnix: now.Add(6 * time.Second).Unix()}
	canonical, err := minecraftremote.CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	envelope := minecraftremote.MinecraftTargetStageReceiptEnvelope{Receipt: receipt,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, canonical))}
	requestID := strings.Repeat("d", 32)
	job, replay, err := db.CommitMinecraftTargetStage(ctx, MinecraftTargetStageCommitRequest{
		OwnerSubject: request.OwnerSubject, RunnerID: request.RunnerID, TransferID: transfer.ID, RequestID: requestID,
		Proof:   MinecraftPlacementNodeProof{RunnerID: request.RunnerID, RequestID: requestID, SignedAt: now.Add(6 * time.Second)},
		Receipt: envelope,
	}, now.Add(6*time.Second))
	if err != nil || replay || job.ResultPlacement.Phase != minecraftremote.PhaseTargetStaged || job.ResultPlacement.TargetProfileID != "" {
		t.Fatalf("v2 receipt did not remain staged-only: job=%#v replay=%v err=%v", job, replay, err)
	}
	persisted, err := db.GetMinecraftPlacement(ctx, request.OwnerSubject, request.ProfileID)
	if err != nil || persisted.TargetProfileID != "" || persisted.Phase != minecraftremote.PhaseTargetStaged {
		t.Fatalf("v2 receipt set a ready target profile: placement=%#v err=%v", persisted, err)
	}
}
