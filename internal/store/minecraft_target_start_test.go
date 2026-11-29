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

func TestAuthorizeMinecraftTargetStartCommitsPlacementAndRunnerJobAtomically(t *testing.T) {
	// The caller supplies local-gate/stopped evidence already checked outside
	// this store transaction; the method only commits authorization and a job.
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	placement := prepareReadyTargetStartPlacementForStoreTest(t, db, now)
	request := targetStartAuthorizationRequestForStoreTest(t, placement, now.Add(7*time.Second))

	result, err := db.AuthorizeMinecraftTargetStart(ctx, request, now.Add(7*time.Second))
	if err != nil || result.Replayed {
		t.Fatalf("target-start authorization replay=%v result=%#v err=%v", result.Replayed, result, err)
	}
	authorized := result.PlacementJob.ResultPlacement
	if result.PlacementJob.Action != string(minecraftremote.ActionAuthorizeTargetStart) ||
		result.PlacementJob.State != "active" || result.PlacementJob.WorkflowID != placement.JobID ||
		result.PlacementJob.PlacementJobID != placement.JobID || result.PlacementJob.PlacementJobKind != minecraftremote.JobOffload ||
		authorized.Phase != minecraftremote.PhaseTargetStartAuthorized || authorized.ActiveLocation != minecraftremote.LocationRemote ||
		authorized.PendingLocation != minecraftremote.LocationRemote || authorized.RuntimeState != minecraftremote.RuntimeStopped ||
		authorized.Revision != placement.Revision+1 || authorized.Epoch != placement.Epoch+1 ||
		authorized.JobID != request.RemoteJob.Permit.JobID || authorized.PermitID != request.RemoteJob.Permit.PermitID ||
		authorized.PermitExpiresAt != request.RemoteJob.Permit.ExpiresAtUnix || authorized.TargetProfileID != placement.TargetProfileID {
		t.Fatalf("authorized placement snapshot is incomplete: %#v", result.PlacementJob)
	}
	if result.RemoteJob.Kind != MinecraftRemoteJobStartSelected || result.RemoteJob.State != MinecraftRemoteJobQueued ||
		result.RemoteJob.RunnerID != placement.TargetID || result.RemoteJob.ProfileID != placement.ProfileID ||
		result.RemoteJob.PlacementRevision != authorized.Revision || result.RemoteJob.WorkloadEpoch != authorized.Epoch ||
		result.RemoteJob.PlacementJobID != authorized.JobID || result.RemoteJob.PlacementPhase != minecraftremote.PhaseTargetStartAuthorized ||
		result.RemoteJob.Permit == nil || *result.RemoteJob.Permit != request.RemoteJob.Permit ||
		result.RemoteJob.PermitSignature != request.RemoteJob.PermitSignature {
		t.Fatalf("queued runner start job is not bound to the authorized placement: %#v", result.RemoteJob)
	}
	persisted, err := db.GetMinecraftPlacement(ctx, request.Transition.OwnerSubject, request.Transition.ProfileID)
	if err != nil || persisted != authorized {
		t.Fatalf("persisted placement=%#v err=%v; want %#v", persisted, err, authorized)
	}
	placementJobs, remoteJobs := targetStartJobCountsForStoreTest(t, db)
	if placementJobs != 1 || remoteJobs != 1 {
		t.Fatalf("committed job counts placement=%d runner=%d; want 1/1", placementJobs, remoteJobs)
	}
	var transitionAudits, runnerAudits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE request_id=? AND action='minecraft.placement.transition' AND target=? AND result='success'`,
		request.Transition.RequestID, request.Transition.ProfileID).Scan(&transitionAudits); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE request_id=? AND action='minecraft.runner.job.enqueue' AND target=? AND result='success'`,
		request.RemoteJob.RequestID, request.RemoteJob.RunnerID).Scan(&runnerAudits); err != nil {
		t.Fatal(err)
	}
	if transitionAudits != 1 || runnerAudits != 1 {
		t.Fatalf("authorization audit rows transition=%d runner=%d; want 1/1", transitionAudits, runnerAudits)
	}
}

func TestAuthorizeMinecraftTargetStartExactReplayReturnsOriginalJobs(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	placement := prepareReadyTargetStartPlacementForStoreTest(t, db, now)
	authorizeAt := now.Add(7 * time.Second)
	request := targetStartAuthorizationRequestForStoreTest(t, placement, authorizeAt)

	first, err := db.AuthorizeMinecraftTargetStart(ctx, request, authorizeAt)
	if err != nil || first.Replayed {
		t.Fatalf("first authorization replay=%v result=%#v err=%v", first.Replayed, first, err)
	}
	replay, err := db.AuthorizeMinecraftTargetStart(ctx, request, authorizeAt.Add(time.Second))
	if err != nil || !replay.Replayed || replay.PlacementJob.ID != first.PlacementJob.ID ||
		replay.RemoteJob.JobID != first.RemoteJob.JobID || replay.PlacementJob.ResultPlacement != first.PlacementJob.ResultPlacement {
		t.Fatalf("exact authorization replay=%#v first=%#v err=%v", replay, first, err)
	}
	placementJobs, remoteJobs := targetStartJobCountsForStoreTest(t, db)
	if placementJobs != 1 || remoteJobs != 1 {
		t.Fatalf("replay created duplicate jobs: placement=%d runner=%d", placementJobs, remoteJobs)
	}
	var transitionAudits, runnerAudits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE request_id=? AND action='minecraft.placement.transition'`,
		request.Transition.RequestID).Scan(&transitionAudits); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE request_id=? AND action='minecraft.runner.job.enqueue'`,
		request.RemoteJob.RequestID).Scan(&runnerAudits); err != nil {
		t.Fatal(err)
	}
	if transitionAudits != 1 || runnerAudits != 1 {
		t.Fatalf("replay duplicated audit rows: transition=%d runner=%d", transitionAudits, runnerAudits)
	}
}

func TestAuthorizeMinecraftTargetStartRejectsPermitJobMismatchWithoutMutation(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	placement := prepareReadyTargetStartPlacementForStoreTest(t, db, now)
	request := targetStartAuthorizationRequestForStoreTest(t, placement, now.Add(7*time.Second))
	request.RemoteJob.Permit.JobID = strings.Repeat("f", 32)
	before, err := db.GetMinecraftPlacement(ctx, request.Transition.OwnerSubject, request.Transition.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AuthorizeMinecraftTargetStart(ctx, request, now.Add(7*time.Second)); !errors.Is(err, ErrMinecraftPlacementUnavailable) {
		t.Fatalf("mismatched signed permit/job binding error=%v; want unavailable", err)
	}
	after, err := db.GetMinecraftPlacement(ctx, request.Transition.OwnerSubject, request.Transition.ProfileID)
	if err != nil || after != before {
		t.Fatalf("rejected permit/job mismatch changed placement: before=%#v after=%#v err=%v", before, after, err)
	}
	placementJobs, remoteJobs := targetStartJobCountsForStoreTest(t, db)
	if placementJobs != 0 || remoteJobs != 0 {
		t.Fatalf("rejected permit/job mismatch left jobs: placement=%d runner=%d", placementJobs, remoteJobs)
	}
}

func TestAuthorizeMinecraftTargetStartRejectsForeignOwnerDeviceWithoutMutation(t *testing.T) {
	ctx := context.Background()
	db := openWorkerTestStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	placement := prepareReadyTargetStartPlacementForStoreTest(t, db, now)
	request := targetStartAuthorizationRequestForStoreTest(t, placement, now.Add(7*time.Second))
	// owner-two has an active owner grant, but this device belongs to owner-one.
	request.Transition.OwnerSubject = "owner-two"
	request.RemoteJob.OwnerSubject = "owner-two"
	request.RemoteJob.Audit.ActorSubject = "owner-two"
	before, err := db.GetMinecraftPlacement(ctx, "owner-one", request.Transition.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AuthorizeMinecraftTargetStart(ctx, request, now.Add(7*time.Second)); !errors.Is(err, ErrMinecraftPlacementUnavailable) {
		t.Fatalf("foreign owner/device authorization error=%v; want unavailable", err)
	}
	after, err := db.GetMinecraftPlacement(ctx, "owner-one", request.Transition.ProfileID)
	if err != nil || after != before {
		t.Fatalf("rejected foreign owner/device changed placement: before=%#v after=%#v err=%v", before, after, err)
	}
	placementJobs, remoteJobs := targetStartJobCountsForStoreTest(t, db)
	if placementJobs != 0 || remoteJobs != 0 {
		t.Fatalf("rejected foreign owner/device left jobs: placement=%d runner=%d", placementJobs, remoteJobs)
	}
}

func prepareReadyTargetStartPlacementForStoreTest(t *testing.T, db *Store, now time.Time) minecraftremote.Placement {
	t.Helper()
	ctx := context.Background()
	transferRequest, _ := setupMinecraftTransferToRunner(t, db, now)
	transferRequest.ManifestID = transferRequest.TransferID
	transfer, _, err := createTestMinecraftTransfer(t, db, &transferRequest, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	remover := &testMinecraftTransferArtifactRemover{expectedID: transfer.ID}
	if _, replay, err := db.CompleteMinecraftTransferDownload(ctx, remover, MinecraftTransferDownloadCompleteRequest{
		Proof: runnerProof(transferRequest.RunnerID, strings.Repeat("a", 32), now.Add(5*time.Second)), ID: transfer.ID,
		CiphertextBytes: transfer.CiphertextBytes, CiphertextSHA256: transfer.CiphertextSHA256,
	}, now.Add(5*time.Second)); err != nil || replay {
		t.Fatalf("complete fixture transfer replay=%v err=%v", replay, err)
	}
	targetPublicKey, targetPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(targetPrivateKey)
	pin := targetAttestationTestRequest(transferRequest.OwnerSubject, transferRequest.DeviceID, transferRequest.RunnerID,
		targetPublicKey, "target-start-pin-idempotency-0001", "target-start-pin", now.Add(5*time.Second))
	pin.Audit = targetAttestationTestAudit(pin, "minecraft.target_attestation_key.pin")
	if _, replay, err := db.PinMinecraftTargetAttestationKey(ctx, pin); err != nil || replay {
		t.Fatalf("pin target fixture key replay=%v err=%v", replay, err)
	}
	placement, err := db.GetMinecraftPlacement(ctx, transferRequest.OwnerSubject, transferRequest.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	targetProfileID := "target-" + strings.Repeat("1", 24)
	receipt := minecraftremote.MinecraftTargetStageReceipt{
		Version: minecraftremote.MinecraftTargetStageReceiptVersion, Purpose: minecraftremote.MinecraftTargetStagePurpose,
		KeyID: minecraftremote.Ed25519KeyID(targetPublicKey), OwnerID: placement.OwnerID, ProfileID: transferRequest.ProfileID,
		TargetID: transferRequest.RunnerID, PlacementJobID: transfer.PlacementJobID, PlacementEpoch: transfer.WorkloadEpoch,
		TransferID: transfer.ID, ManifestID: transfer.ManifestID, ManifestDigest: transfer.ManifestSHA256,
		SourceBackupID: transfer.BackupID, SourceBackupSHA256: transfer.BackupSHA256, SourceBackupBytes: transfer.BackupBytes,
		SoftwareFamily: "paper", GameVersion: "1.21.1", SoftwareVersion: "1.21.1", JavaMajor: 25,
		LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: strings.Repeat("e", 64),
		CandidateID: targetProfileID, CandidateTreeSHA256: strings.Repeat("2", 64), TargetProfileID: targetProfileID,
		MemoryMiB: 2048, CandidateState: "ready", IssuedAtUnix: now.Add(6 * time.Second).Unix(),
	}
	receipt.RuntimeContractSHA256, err = minecraftremote.MinecraftRuntimeContractSHA256(receipt.SoftwareFamily,
		receipt.GameVersion, receipt.SoftwareVersion, receipt.JavaMajor, receipt.LaunchKind, receipt.Entrypoint, receipt.EntrypointSHA256)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := minecraftremote.CanonicalMinecraftTargetStageReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	envelope := minecraftremote.MinecraftTargetStageReceiptEnvelope{Receipt: receipt,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(targetPrivateKey, canonical))}
	requestID := strings.Repeat("d", 32)
	if _, replay, err := db.CommitMinecraftTargetStage(ctx, MinecraftTargetStageCommitRequest{
		OwnerSubject: transferRequest.OwnerSubject, RunnerID: transferRequest.RunnerID, TransferID: transfer.ID,
		RequestID: requestID, Proof: MinecraftPlacementNodeProof{RunnerID: transferRequest.RunnerID,
			RequestID: requestID, SignedAt: now.Add(6 * time.Second)}, Receipt: envelope,
	}, now.Add(6*time.Second)); err != nil || replay {
		t.Fatalf("commit ready target-stage fixture replay=%v err=%v", replay, err)
	}
	ready, err := db.GetMinecraftPlacement(ctx, transferRequest.OwnerSubject, transferRequest.ProfileID)
	if err != nil || ready.Phase != minecraftremote.PhaseTargetStaged || ready.TargetProfileID != targetProfileID {
		t.Fatalf("fixture did not persist a ready target profile: placement=%#v err=%v", ready, err)
	}
	return ready
}

func targetStartAuthorizationRequestForStoreTest(t *testing.T, placement minecraftremote.Placement,
	now time.Time) MinecraftTargetStartAuthorizationRequest {
	t.Helper()
	permitPublicKey, permitPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(permitPrivateKey)
	permitID, err := minecraftremote.NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	permit, err := minecraftremote.NewStartPermit(placement.OwnerID, placement.ProfileID, placement.TargetID,
		minecraftremote.LocationRemote, placement.JobID, placement.Epoch+1, now,
		now.Add(minecraftremote.MaxStartPermitLifetime), permitID, permitPublicKey, placement.TargetProfileID)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := minecraftremote.SignStartPermit(permit, permitPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := minecraftremote.VerifyStartPermit(permit, signature, permitPublicKey, minecraftremote.StartPermitExpectation{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: placement.TargetID,
		StartLocation: string(minecraftremote.LocationRemote), JobID: placement.JobID, Epoch: placement.Epoch + 1,
		TargetProfileID: placement.TargetProfileID,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	const requestID = "target-start-authorization-request-0001"
	const requestKey = "target-start-authorization-idempotency-01"
	const requestDigestLabel = "target-start-authorization-body-1"
	transition := placementTransitionRequest(placement, minecraftremote.ActionAuthorizeTargetStart,
		requestKey, requestID, requestDigestLabel)
	transition.Evidence.OwnerConfirmed = true
	transition.Evidence.LocalStopped = true
	transition.Evidence.TargetReady = true
	transition.Evidence.RemoteStopped = true
	transition.Evidence.TargetProfileID = placement.TargetProfileID
	transition.Evidence.BackupID = placement.BackupID
	transition.Evidence.BackupSHA256 = placement.BackupSHA256
	transition.Evidence.BackupBytes = placement.BackupBytes
	transition.Evidence.Permit = &verified
	transition.Evidence.Now = now
	next, err := minecraftremote.AdvancePlacement(placement, transition.Action, transition.Evidence)
	if err == nil {
		err = minecraftremote.ValidatePlacement(next)
	}
	if err != nil {
		t.Fatalf("valid target-start permit could not prepare transition: %v", err)
	}
	remoteRequest := remoteJobEnqueueRequest(now, transition.OwnerSubject, placement.TargetID, placement.ProfileID,
		string(MinecraftRemoteJobStartSelected), requestID, requestKey, requestDigestLabel)
	remoteRequest.PlacementRevision = next.Revision
	remoteRequest.WorkloadEpoch = next.Epoch
	remoteRequest.PlacementJobID = next.JobID
	remoteRequest.PlacementJobKind = next.JobKind
	remoteRequest.PlacementPhase = next.Phase
	remoteRequest.Permit = permit
	remoteRequest.PermitSignature = signature
	remoteRequest.VerifiedPermit = &verified
	return MinecraftTargetStartAuthorizationRequest{Transition: transition, RemoteJob: remoteRequest}
}

func targetStartJobCountsForStoreTest(t *testing.T, db *Store) (int, int) {
	t.Helper()
	var placementJobs, remoteJobs int
	if err := db.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM minecraft_placement_jobs
		WHERE profile_id='survival-world' AND action='authorize-target-start'`).Scan(&placementJobs); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM minecraft_remote_jobs
		WHERE profile_id='survival-world' AND kind='start-selected'`).Scan(&remoteJobs); err != nil {
		t.Fatal(err)
	}
	return placementJobs, remoteJobs
}
